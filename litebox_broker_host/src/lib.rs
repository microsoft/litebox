// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Portable host endpoint for broker associations.
//!
//! This crate is the trusted counterpart to `litebox_broker_local`. The local
//! endpoint turns in-sandbox object operations into broker requests; this host
//! endpoint authenticates the peer during association setup, creates its
//! `litebox_broker_core` process, validates its shared-buffer use, dispatches
//! requests to the core, and returns correlated responses. It also coordinates
//! broker-to-local readiness notifications.
//!
//! The endpoint is channel-neutral. Deployments provide host channels through
//! `litebox_broker_transport`; concrete bindings such as
//! `litebox_broker_transport_linux_userland` decide how messages move.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::any::Any;

use litebox_broker_core::fs::FileResult;
use litebox_broker_core::readiness::ReadinessSink;
use litebox_broker_core::unix_socket::UnixSocketResult;
use litebox_broker_core::{
    BrokerError, BrokerProcess, CallerCredential, ChildImage, ProcessImage, ProcessKey,
};
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fs::{
    ChmodFileRequest, ChmodHandleRequest, ChownFileRequest, FileError, FilePathResponse,
    HandleFilePathRequest, HandleFileStatusRequest, IsTerminalFileRequest, LockFileRequest,
    MAX_FILE_TRANSFER_SIZE, MkdirFileRequest, MountFileRequest, MoveMountFileRequest,
    OpenFileRequest, OpenFileResponse, PathFileStatusRequest, ReadDirectoryRequest,
    ReadFileRequest, ReadFileResponse, ReadLinkFileRequest, RenameFileRequest, RmdirFileRequest,
    SeekFileRequest, SeekFileResponse, SetTimesFileRequest, SymlinkFileRequest,
    TerminalControlFileRequest, TruncateFileRequest, UnlinkFileRequest, WriteFileRequest,
    WriteFileResponse,
};
use litebox_broker_protocol::message::{
    BrokerHandshakeResponse, BrokerOperation, BrokerRequest, BrokerResponse, BrokerResult,
    FileRequest, FileResponse, ProcessGroupRequest, ProcessGroupResponse, ProcessRequest,
    ProcessResponse, ReadinessQueueRequest, ReadinessQueueResponse, SegmentRequest,
    SegmentResponse, SharedFutexRequest, SharedFutexResponse, SignalRequest, SignalResponse,
    SocketRequest, SocketResponse, ThreadRequest, ThreadResponse, UnixSocketRequest,
    UnixSocketResponse, VsockSocketRequest, VsockSocketResponse,
};
use litebox_broker_protocol::process::{
    DuplicateObjectsToChildRequest, ExitChildProcessRequest, GetHostNamesRequest, HostName,
    HostNameSizes, HostNames, MAX_CHILD_MEMORY_WRITE_SIZE, MAX_CHILD_OBJECT_DUPLICATES,
    MAX_EXISTING_RUNNER_START_SIZE, MAX_HOST_NAME_SIZE, MAX_PROCESS_BOOTSTRAP_SIZE,
    MAX_RUNNER_DESCRIPTOR_SIZE, ProcessStartupData, ProcessStartupDescriptor, SetHostNameRequest,
    StartChildProcessRequest, StartChildWithExistingRunnerRequest, WriteChildMemoryRequest,
};
use litebox_broker_protocol::random::MAX_RANDOM_TRANSFER_SIZE;
use litebox_broker_protocol::readiness_queue::{
    CreateReadinessQueueResponse, MAX_READINESS_QUEUE_EVENTS, READY_EVENT_SIZE, TakeReadyResponse,
};
use litebox_broker_protocol::shared_buffer::{
    SHARED_BUFFER_LAYOUT, SHARED_BUFFER_SLOT_COUNT, SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence,
    SharedBufferSlotIndex,
};
use litebox_broker_protocol::signal::OpenSignalsResponse;
use litebox_broker_protocol::socket::{
    AcceptSocketResponse, BindSocketResponse, ConnectSocketResponse, CreateSocketResponse,
    ListenSocketResponse, MAX_SOCKET_PEEK_SIZE, MAX_SOCKET_TRANSFER_SIZE, MAX_TCP_LISTEN_BACKLOG,
    MAX_UDP_DATAGRAM_SIZE, ReceiveFlags, ReceiveFromSocketResponse, ReceiveSocketResponse,
    SendSocketResponse, SendToSocketResponse, SocketOutcome,
};
use litebox_broker_protocol::timer::ReadClocksResponse;
use litebox_broker_protocol::unix_socket::{
    AcceptUnixSocketResponse, CreateUnixSocketPairResponse, CreateUnixSocketResponse,
    ENCODED_TRANSFERRED_OBJECT_SIZE, GetUnixSocketNameResponse, GetUnixSocketOptionResponse,
    MAX_ENCODED_UNIX_SOCKET_ADDRESS_SIZE, MAX_ENCODED_UNIX_SOCKET_NAME_SIZE,
    MAX_UNIX_SOCKET_OBJECTS, MAX_UNIX_SOCKET_TRANSFER_SIZE, ReceiveOptions,
    ReceiveUnixSocketResponse, SendUnixSocketResponse, UnixSocketAddress, UnixSocketError,
};
use litebox_broker_protocol::vsock_socket::{
    AcceptVsockSocketResponse, GetVsockSocketNameResponse, MAX_VSOCK_LISTEN_BACKLOG,
};
use litebox_broker_protocol::{
    BROKER_PROTOCOL_VERSION, ObjectHandle, ProcessId, RequestId, SharedObjectToken,
};
use litebox_broker_transport::channel::{HostReceive, HostSetupChannel, PeerCredential};
use litebox_broker_transport::shared_memory::{
    SharedBuffer, SharedBufferError, SharedBufferPool, SharedMemory,
};
use litebox_platform::buffer::{Buffer, Fault, ReadBuffer, WriteBuffer};
use spin::mutex::SpinMutex;

mod error;
mod fd;
pub mod readiness;
#[cfg(feature = "test-support")]
pub mod test_support;

pub use error::{BrokerHostError, Result};

/// Negotiated active association, or a terminal outcome reached during setup.
pub type ConnectionSetup<Memory> =
    core::result::Result<BrokerHostAssociation<Memory>, ConnectionTermination>;

/// Active portable broker association.
///
/// Deployments may share this value across bounded workers. Each request is
/// executed independently, while shared-buffer usage is synchronized and
/// released immediately before publishing the response.
pub struct BrokerHostAssociation<Memory: SharedMemory> {
    process: Arc<BrokerProcess>,
    shared_buffers: Arc<SharedBufferPool<Memory>>,
    readiness_sink: Arc<dyn ReadinessSink>,
    state: SpinMutex<AssociationState>,
}

struct AssociationState {
    failed: bool,
    shared_buffer_usage: SharedBufferUsage,
}

impl<Memory: SharedMemory> BrokerHostAssociation<Memory> {
    fn new(
        process: Arc<BrokerProcess>,
        shared_buffers: Arc<SharedBufferPool<Memory>>,
        readiness_sink: Arc<dyn ReadinessSink>,
    ) -> Self {
        Self {
            process,
            shared_buffers,
            readiness_sink,
            state: SpinMutex::new(AssociationState {
                failed: false,
                shared_buffer_usage: SharedBufferUsage::new(),
            }),
        }
    }

    /// Commits process startup after installation and validation.
    pub fn activate_process(&self) -> litebox_broker_core::Result<()> {
        self.process.complete_start()
    }

    /// Treats association loss as owner death; cleanup waits for confirmed runner teardown.
    pub fn association_ending(&self) {
        self.process.handle_owner_death();
    }

    /// Requests cancellation of provider operations after the peer disconnects.
    pub fn request_cancellation(&self) {
        self.process.request_cancellation();
    }

    /// Completes non-unwinding association teardown and releases its process ID.
    pub fn finish(self) {
        self.process.retire(true);
    }

    /// Executes one active request and emits its response.
    ///
    /// Any fatal broker or response-channel error permanently fails this
    /// association. Recoverable broker operation errors are emitted normally in
    /// the correlated response.
    pub fn execute_request<ChannelError>(
        &self,
        request: BrokerRequest,
        send_response: impl FnOnce(&BrokerResponse) -> core::result::Result<(), ChannelError>,
    ) -> Result<(), ChannelError> {
        self.execute_request_with(
            request,
            |_process, _operation, _shared_buffers| None,
            send_response,
        )
    }

    /// Executes one active request with an optional deployment-specific operation handler.
    ///
    /// The extension runs after shared-buffer ownership is validated and while
    /// any operation-scoped sequence remains reserved for this request.
    pub fn execute_request_with<ChannelError>(
        &self,
        request: BrokerRequest,
        extension: impl FnOnce(
            &BrokerProcess,
            &BrokerOperation,
            &SharedBufferPool<Memory>,
        ) -> Option<core::result::Result<BrokerResult, RequestFailure>>,
        send_response: impl FnOnce(&BrokerResponse) -> core::result::Result<(), ChannelError>,
    ) -> Result<(), ChannelError> {
        let BrokerRequest {
            request_id,
            operation,
        } = request;
        let buffer_sequence = operation.shared_buffer();

        {
            let mut state = self.state.lock();
            if state.failed {
                return Err(BrokerHostError::AssociationFailed);
            }
            if let Some(sequence) = buffer_sequence
                && let Err(error) = state.shared_buffer_usage.begin(
                    request_id,
                    sequence,
                    self.shared_buffers.layout(),
                )
            {
                state.failed = true;
                return Err(BrokerHostError::Broker(error));
            }
        }

        let request_result = match extension(&self.process, &operation, &self.shared_buffers) {
            Some(result) => result,
            None => handle_request(
                &self.process,
                operation,
                &self.shared_buffers,
                &self.readiness_sink,
            ),
        };
        let result = match complete_request(request_result) {
            Ok(result) => result,
            Err(error) => {
                self.state.lock().failed = true;
                return Err(BrokerHostError::Broker(error));
            }
        };
        if let Some(sequence) = buffer_sequence {
            self.state
                .lock()
                .shared_buffer_usage
                .end(request_id, sequence);
        }
        let response = BrokerResponse { request_id, result };
        if let Err(error) = send_response(&response) {
            self.state.lock().failed = true;
            return Err(BrokerHostError::Channel(error));
        }
        Ok(())
    }
}

/// Returns the host names a host gives its root processes unless its
/// configuration says otherwise: the host name `litebox` and an empty domain
/// name.
#[must_use]
pub fn default_host_names() -> HostNames {
    const LITEBOX: HostName = HostName::new(b"litebox").unwrap();
    HostNames {
        host: LITEBOX,
        domain: HostName::default(),
    }
}

/// Authenticates and negotiates one broker control connection for `process`,
/// which the broker created for the connecting runner.
///
/// The runner must authenticate with `process`'s credential. The caller keeps
/// `process`, and ends it if setup fails.
pub fn setup_connection<SetupChannel, Memory, ChannelError>(
    process: &Arc<BrokerProcess>,
    startup: Option<ProcessStartupData>,
    setup_channel: &mut SetupChannel,
    shared_buffers: Arc<SharedBufferPool<Memory>>,
    readiness_sink: Arc<dyn ReadinessSink>,
    send_shared_memory: impl FnOnce(&mut SetupChannel) -> core::result::Result<(), ChannelError>,
) -> Result<ConnectionSetup<Memory>, ChannelError>
where
    SetupChannel: HostSetupChannel<Error = ChannelError>,
    Memory: SharedMemory,
{
    if shared_buffers.layout() != SHARED_BUFFER_LAYOUT {
        return Err(BrokerHostError::SharedBufferLayoutMismatch);
    }
    let startup = match startup {
        Some(ProcessStartupData { payload }) => {
            if payload.len() > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
                return Err(BrokerHostError::Broker(ErrorCode::ResourceExhausted));
            }
            let bootstrap_length = u32::try_from(payload.len())
                .map_err(|_| BrokerHostError::Broker(ErrorCode::ResourceExhausted))?;
            let buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], bootstrap_length)
                .map_err(|_| BrokerHostError::Broker(ErrorCode::Internal))?;
            write_shared_buffer(
                &shared_buffers,
                buffer,
                &payload,
                MAX_PROCESS_BOOTSTRAP_SIZE,
            )
            .map_err(|error| BrokerHostError::Broker(error.into()))?;
            Some(ProcessStartupDescriptor { buffer })
        }
        None => None,
    };
    let limits = process.core().limits();
    // Sockets and object references (shared pipes, timers, signals, and files
    // such as stdio devices) register readiness. Add future resource limits
    // here so every live registration fits in the association's shared
    // readiness sink.
    let max_live_readiness_registrations = limits
        .max_sockets
        .min(limits.max_sockets_per_process)
        .saturating_add(limits.max_references.min(limits.max_references_per_process));
    if max_live_readiness_registrations > readiness_sink.max_tracked_objects() {
        return Err(BrokerHostError::Broker(ErrorCode::ResourceExhausted));
    }

    let peer_credential = setup_channel
        .peer_credential()
        .map_err(BrokerHostError::Channel)?;
    let caller_credential = match peer_credential {
        PeerCredential::HostGuaranteed => CallerCredential::HostGuaranteed,
        PeerCredential::Unauthenticated => CallerCredential::Unauthenticated,
        _ => return Err(BrokerHostError::Broker(ErrorCode::PolicyDenied)),
    };
    loop {
        let request = match setup_channel
            .recv_handshake_request()
            .map_err(BrokerHostError::Channel)?
        {
            HostReceive::Message(request) => request,
            HostReceive::ProtocolViolation => {
                setup_channel
                    .send_handshake_response(&BrokerHandshakeResponse::Error(
                        ErrorCode::ProtocolState,
                    ))
                    .map_err(BrokerHostError::Channel)?;
                return Ok(Err(ConnectionTermination::ProtocolViolation));
            }
            HostReceive::PeerClosed => {
                return Ok(Err(ConnectionTermination::PeerClosed));
            }
        };

        let negotiated = request.protocol_version == BROKER_PROTOCOL_VERSION;
        if !negotiated {
            setup_channel
                .send_handshake_response(&BrokerHandshakeResponse::VersionMismatch {
                    broker_protocol_version: BROKER_PROTOCOL_VERSION,
                })
                .map_err(BrokerHostError::Channel)?;
            continue;
        }

        if process.caller_credential() != caller_credential {
            let error = ErrorCode::PolicyDenied;
            setup_channel
                .send_handshake_response(&BrokerHandshakeResponse::Error(error))
                .map_err(BrokerHostError::Channel)?;
            return Ok(Err(ConnectionTermination::Rejected(error)));
        }
        // A parent may have duplicated references into this process before it
        // connected.
        if let Err(error) = process.register_readiness(&readiness_sink) {
            let error = ErrorCode::from(error);
            setup_channel
                .send_handshake_response(&BrokerHandshakeResponse::Error(error))
                .map_err(BrokerHostError::Channel)?;
            return Ok(Err(ConnectionTermination::Rejected(error)));
        }
        let response = BrokerHandshakeResponse::Negotiated {
            broker_protocol_version: BROKER_PROTOCOL_VERSION,
            process_id: process.id(),
            initial_thread_id: process.initial_thread_id(),
            startup,
        };
        setup_channel
            .send_handshake_response(&response)
            .map_err(BrokerHostError::Channel)?;
        send_shared_memory(setup_channel).map_err(BrokerHostError::Channel)?;
        return Ok(Ok(BrokerHostAssociation::new(
            Arc::clone(process),
            shared_buffers,
            readiness_sink,
        )));
    }
}

type RequestResult<T> = core::result::Result<T, RequestFailure>;

/// Failure classification for broker request handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestFailure {
    /// Return an error result and keep serving the association.
    Respond(ErrorCode),
    /// Fail the association without publishing a response.
    Abort(ErrorCode),
}

impl From<litebox_broker_core::BrokerError> for RequestFailure {
    fn from(error: litebox_broker_core::BrokerError) -> Self {
        match error {
            litebox_broker_core::BrokerError::Internal
            | litebox_broker_core::BrokerError::BrokerCoreAlreadyExists => {
                Self::Abort(ErrorCode::Internal)
            }
            error => Self::Respond(error.into()),
        }
    }
}

impl From<RequestFailure> for ErrorCode {
    fn from(error: RequestFailure) -> Self {
        match error {
            RequestFailure::Respond(error) | RequestFailure::Abort(error) => error,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SharedBufferSlotState {
    Unused,
    Idle(RequestId),
    Active(RequestId),
}

struct SharedBufferUsage {
    slots: [SharedBufferSlotState; SHARED_BUFFER_SLOT_COUNT as usize],
}

impl SharedBufferUsage {
    const fn new() -> Self {
        Self {
            slots: [SharedBufferSlotState::Unused; SHARED_BUFFER_SLOT_COUNT as usize],
        }
    }

    fn begin(
        &mut self,
        request_id: RequestId,
        sequence: SharedBufferSequence,
        layout: litebox_broker_protocol::shared_buffer::SharedBufferLayout,
    ) -> core::result::Result<(), ErrorCode> {
        let descriptors = sequence
            .descriptors(layout)
            .map_err(|_| ErrorCode::MalformedRequest)?;
        for descriptor in descriptors {
            let slot = &self.slots[descriptor.slot_index.0 as usize];
            // A local lease spans response consumption, so honest reuse of this
            // slot always carries a newer, non-wrapping request ID.
            match *slot {
                SharedBufferSlotState::Unused => {}
                SharedBufferSlotState::Idle(last_request_id) if request_id > last_request_id => {}
                SharedBufferSlotState::Idle(_) | SharedBufferSlotState::Active(_) => {
                    return Err(ErrorCode::MalformedRequest);
                }
            }
        }
        for descriptor in sequence
            .descriptors(layout)
            .expect("validated shared-buffer sequence must remain valid")
        {
            self.slots[descriptor.slot_index.0 as usize] =
                SharedBufferSlotState::Active(request_id);
        }
        Ok(())
    }

    fn end(&mut self, request_id: RequestId, sequence: SharedBufferSequence) {
        for descriptor in sequence
            .descriptors(SHARED_BUFFER_LAYOUT)
            .expect("active shared-buffer sequence must remain valid")
        {
            let slot = &mut self.slots[descriptor.slot_index.0 as usize];
            assert_eq!(
                *slot,
                SharedBufferSlotState::Active(request_id),
                "shared-buffer slot state changed before response emission"
            );
            *slot = SharedBufferSlotState::Idle(request_id);
        }
    }
}

fn complete_request(
    result: RequestResult<BrokerResult>,
) -> core::result::Result<BrokerResult, ErrorCode> {
    match result {
        Ok(response) => Ok(response),
        Err(RequestFailure::Respond(error)) => Ok(BrokerResult::Error(error)),
        Err(RequestFailure::Abort(error)) => Err(error),
    }
}

fn handle_request<Memory: SharedMemory>(
    process: &BrokerProcess,
    operation: BrokerOperation,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<BrokerResult> {
    match operation {
        BrokerOperation::Thread(request) => {
            handle_thread_request(process, request).map(BrokerResult::Thread)
        }
        BrokerOperation::Fd(request) => {
            fd::handle(process, request, shared_buffers, readiness_sink).map(BrokerResult::Fd)
        }
        BrokerOperation::CloseObject(handle) => process
            .close_object_reference(handle)
            .map(|()| BrokerResult::ObjectClosed)
            .map_err(RequestFailure::from),
        BrokerOperation::CheckReadiness(handle) => process
            .check_readiness(handle)
            .map(BrokerResult::Readiness)
            .map_err(RequestFailure::from),
        BrokerOperation::GetStatusFlags(handle) => process
            .get_status_flags(handle)
            .map(BrokerResult::StatusFlags)
            .map_err(RequestFailure::from),
        BrokerOperation::SetStatusFlags(request) => process
            .set_status_flags(request)
            .map(|()| BrokerResult::StatusFlagsSet)
            .map_err(RequestFailure::from),
        BrokerOperation::Process(request) => {
            handle_process_request(process, request, shared_buffers, readiness_sink)
                .map(BrokerResult::Process)
        }
        BrokerOperation::ReadClocks => {
            let (monotonic, realtime) = litebox_broker_core::timer::read_clocks(process);
            Ok(BrokerResult::ReadClocks(ReadClocksResponse {
                monotonic,
                realtime,
            }))
        }
        BrokerOperation::Signal(request) => {
            handle_signal_request(process, request, readiness_sink).map(BrokerResult::Signal)
        }
        BrokerOperation::ReadinessQueue(request) => {
            handle_readiness_queue_request(process, request, shared_buffers, readiness_sink)
                .map(BrokerResult::ReadinessQueue)
        }
        BrokerOperation::ProcessGroup(request) => {
            handle_process_group_request(process, request).map(BrokerResult::ProcessGroup)
        }
        BrokerOperation::SharedFutex(request) => {
            handle_shared_futex_request(process, request, readiness_sink)
                .map(BrokerResult::SharedFutex)
        }
        BrokerOperation::Segment(request) => {
            handle_segment_request(process, request).map(BrokerResult::Segment)
        }
        BrokerOperation::Socket(request) => {
            handle_socket_request(process, request, shared_buffers, readiness_sink)
                .map(BrokerResult::Socket)
        }
        BrokerOperation::UnixSocket(request) => {
            handle_unix_socket_request(process, request, shared_buffers, readiness_sink)
                .map(BrokerResult::UnixSocket)
        }
        BrokerOperation::VsockSocket(request) => {
            handle_vsock_socket_request(process, request, shared_buffers, readiness_sink)
                .map(BrokerResult::VsockSocket)
        }
        BrokerOperation::FillRandom(buffer) => {
            validate_shared_buffer(buffer, MAX_RANDOM_TRANSFER_SIZE)?;
            let length = buffer.length() as usize;
            let mut data = [0u8; MAX_RANDOM_TRANSFER_SIZE as usize];
            let data = &mut data[..length];
            litebox_broker_core::random::fill(process, data).map_err(RequestFailure::from)?;
            write_shared_buffer(shared_buffers, buffer, data, MAX_RANDOM_TRANSFER_SIZE)?;
            Ok(BrokerResult::RandomFilled)
        }
        BrokerOperation::File(request) => {
            handle_file_request(process, request, shared_buffers, readiness_sink)
                .map(BrokerResult::File)
        }
    }
}

fn handle_thread_request(
    process: &BrokerProcess,
    request: ThreadRequest,
) -> RequestResult<ThreadResponse> {
    let response = match request {
        ThreadRequest::Create => process.create_thread().map(ThreadResponse::Create),
        ThreadRequest::Exit(thread_id) => process
            .exit_thread(thread_id)
            .map(|()| ThreadResponse::Exit),
    };
    response.map_err(RequestFailure::from)
}

fn handle_process_request<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: ProcessRequest,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<ProcessResponse> {
    let response = match request {
        ProcessRequest::AllocateChild(request) => process
            .allocate_child_process(request)
            .map(ProcessResponse::AllocateChild),
        ProcessRequest::CreateNamespaces(request) => process
            .create_namespaces(request)
            .map(|()| ProcessResponse::CreateNamespaces),
        ProcessRequest::JoinNamespaces(request) => process
            .join_namespaces(request)
            .map(ProcessResponse::JoinNamespaces),
        ProcessRequest::DuplicateObjectsToChild(request) => {
            return duplicate_objects_to_child(process, request, shared_buffers, readiness_sink)
                .map(|()| ProcessResponse::DuplicateObjectsToChild);
        }
        // These need a platform launcher; see `handle_process_operation`.
        ProcessRequest::WriteChildMemory(_)
        | ProcessRequest::StartChild(_)
        | ProcessRequest::StartChildWithExistingRunner(_)
        | ProcessRequest::CreateChildConnection(_) => {
            return Err(RequestFailure::Respond(ErrorCode::UnsupportedOperation));
        }
        ProcessRequest::ExitChild(ExitChildProcessRequest {
            child_process_id,
            exit_status,
        }) => process
            .exit_child_process(child_process_id, exit_status)
            .map(|()| ProcessResponse::ExitChild),
        ProcessRequest::CancelChild(child_process_id) => process
            .cancel_child_process(child_process_id)
            .map(|()| ProcessResponse::CancelChild),
        ProcessRequest::ReportExitStatus(exit_status) => process
            .report_exit_status(exit_status)
            .map(|()| ProcessResponse::ReportExitStatus),
        ProcessRequest::SetChildExitRetention(enabled) => process
            .set_child_exit_retention(enabled)
            .map(|()| ProcessResponse::SetChildExitRetention),
        ProcessRequest::SetOrphanAdoption(enabled) => process
            .set_orphan_adoption(enabled)
            .map(|()| ProcessResponse::SetOrphanAdoption),
        ProcessRequest::CollectChildExit(selector) => process
            .collect_child_exit(selector)
            .map(ProcessResponse::CollectChildExit),
        ProcessRequest::GetInfo(process_id) => process
            .process_info(process_id)
            .map(ProcessResponse::GetInfo),
        ProcessRequest::GetThreadInfo(thread_id) => process
            .thread_info(thread_id)
            .map(ProcessResponse::GetThreadInfo),
        ProcessRequest::GetChildrenCpuTime => process
            .children_cpu_time()
            .map(ProcessResponse::GetChildrenCpuTime),
        ProcessRequest::GetResourceLimit(request) => process
            .get_resource_limit(request.process_id, request.resource)
            .map(ProcessResponse::GetResourceLimit),
        ProcessRequest::SetResourceLimit(request) => process
            .set_resource_limit(request.process_id, request.resource, request.limit)
            .map(ProcessResponse::SetResourceLimit),
        ProcessRequest::GetHostNames(request) => {
            return get_host_names(process, request, shared_buffers)
                .map(ProcessResponse::GetHostNames);
        }
        ProcessRequest::SetHostName(SetHostNameRequest {
            process_id,
            kind,
            name,
        }) => {
            let name = read_shared_buffer(shared_buffers, name, MAX_HOST_NAME_SIZE)?;
            let name = HostName::new(&name).expect("the buffer holds at most a name");
            process
                .set_host_name(process_id, kind, name)
                .map(|()| ProcessResponse::SetHostName)
        }
        ProcessRequest::OpenProcessHandle(request) => process
            .open_process_handle(request.process_id, request.flags, readiness_sink)
            .map(ProcessResponse::OpenProcessHandle),
        ProcessRequest::GetParentExitSignal(process_id) => process
            .get_parent_exit_signal(process_id)
            .map(ProcessResponse::GetParentExitSignal),
        ProcessRequest::SetParentExitSignal(request) => process
            .set_parent_exit_signal(request.process_id, request.signal)
            .map(|()| ProcessResponse::SetParentExitSignal),
    };
    response.map_err(RequestFailure::from)
}

/// Writes the host names the request selects into its shared buffer, the
/// host name and then the domain name, and returns their sizes.
fn get_host_names<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: GetHostNamesRequest,
    shared_buffers: &SharedBufferPool<Memory>,
) -> RequestResult<HostNameSizes> {
    const BUFFER_SIZE: u32 = 2 * MAX_HOST_NAME_SIZE;

    let GetHostNamesRequest { process_id, buffer } = request;
    if buffer.length() != BUFFER_SIZE {
        return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
    }
    let names = process
        .get_host_names(process_id)
        .map_err(RequestFailure::from)?;
    let (host, domain) = (names.host.as_bytes(), names.domain.as_bytes());
    let length = host.len() + domain.len();
    let mut data = [0; BUFFER_SIZE as usize];
    data[..host.len()].copy_from_slice(host);
    data[host.len()..length].copy_from_slice(domain);
    write_shared_buffer(shared_buffers, buffer, &data[..length], BUFFER_SIZE)?;
    let size = |name: &[u8]| u32::try_from(name.len()).expect("names are bounded");
    Ok(HostNameSizes {
        host: size(host),
        domain: size(domain),
    })
}

/// Duplicates the handles in the request's shared buffer into the pending
/// child, overwriting them with the child's handles.
fn duplicate_objects_to_child<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: DuplicateObjectsToChildRequest,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<()> {
    const HANDLE_SIZE: usize = ObjectHandle::ENCODED_SIZE;
    const _: () = assert!(
        MAX_CHILD_OBJECT_DUPLICATES as usize * HANDLE_SIZE == SHARED_BUFFER_SLOT_SIZE as usize
    );

    let DuplicateObjectsToChildRequest {
        child_process_id,
        handles: buffer,
    } = request;
    let mut data = read_shared_buffer(shared_buffers, buffer, SHARED_BUFFER_SLOT_SIZE)?;
    if data.is_empty() || data.len() % HANDLE_SIZE != 0 {
        return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
    }
    let mut handles = Vec::new();
    handles
        .try_reserve_exact(data.len() / HANDLE_SIZE)
        .map_err(|_| RequestFailure::Respond(ErrorCode::OutOfMemory))?;
    handles.extend(ObjectHandle::decode_all(&data));
    let duplicates = process
        .duplicate_object_references_to_child(child_process_id, &handles, readiness_sink)
        .map_err(RequestFailure::from)?;
    for (bytes, duplicate) in data
        .as_chunks_mut::<HANDLE_SIZE>()
        .0
        .iter_mut()
        .zip(duplicates)
    {
        *bytes = duplicate.encode();
    }
    write_shared_buffer(shared_buffers, buffer, &data, SHARED_BUFFER_SLOT_SIZE)
}

fn handle_file_request<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: FileRequest,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<FileResponse> {
    match request {
        FileRequest::Open(OpenFileRequest {
            dir,
            path,
            user,
            access,
            flags,
            mode,
        }) => {
            let path = read_file_path(shared_buffers, path)?;
            match litebox_broker_core::fs::open(
                process,
                dir,
                &path,
                user,
                access,
                flags,
                mode,
                readiness_sink,
            )
            .map_err(RequestFailure::from)?
            {
                Ok(handle) => Ok(FileResponse::Open(OpenFileResponse { handle })),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::Read(ReadFileRequest {
            handle,
            buffer,
            offset,
        }) => {
            let mut output = shared_buffer(shared_buffers, buffer, MAX_FILE_TRANSFER_SIZE)?;
            match litebox_broker_core::fs::read(process, handle, &mut output, offset)
                .map_err(RequestFailure::from)?
            {
                Ok(read) => Ok(FileResponse::Read(ReadFileResponse {
                    read: u32::try_from(read).expect("validated file read length must fit in u32"),
                })),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::Write(WriteFileRequest {
            handle,
            buffer,
            offset,
        }) => {
            let data = shared_buffer(shared_buffers, buffer, MAX_FILE_TRANSFER_SIZE)?;
            match litebox_broker_core::fs::write(process, handle, &data, offset)
                .map_err(RequestFailure::from)?
            {
                Ok(written) => Ok(FileResponse::Write(WriteFileResponse {
                    written: u32::try_from(written)
                        .expect("validated file write length must fit in u32"),
                })),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::Seek(SeekFileRequest {
            handle,
            offset,
            whence,
        }) => match litebox_broker_core::fs::seek(process, handle, offset, whence)
            .map_err(RequestFailure::from)?
        {
            Ok(offset) => Ok(FileResponse::Seek(SeekFileResponse { offset })),
            Err(error) => Ok(FileResponse::Failed(error)),
        },
        FileRequest::Truncate(TruncateFileRequest {
            handle,
            length,
            reset_offset,
        }) => {
            match litebox_broker_core::fs::truncate(process, handle, length, reset_offset)
                .map_err(RequestFailure::from)?
            {
                Ok(()) => Ok(FileResponse::Truncate),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::Lock(LockFileRequest { handle, operation }) => {
            match litebox_broker_core::fs::lock(process, handle, operation)
                .map_err(RequestFailure::from)?
            {
                Ok(()) => Ok(FileResponse::Lock),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::ReadDirectory(ReadDirectoryRequest {
            handle,
            buffer,
            mode,
        }) => {
            let mut output = shared_buffer(shared_buffers, buffer, MAX_FILE_TRANSFER_SIZE)?;
            match litebox_broker_core::fs::read_directory(process, handle, &mut output, mode)
                .map_err(RequestFailure::from)?
            {
                Ok(response) => Ok(FileResponse::ReadDirectory(response)),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::PathStatus(PathFileStatusRequest {
            dir,
            path,
            user,
            follow_symlinks,
        }) => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::path_status(
                    process,
                    dir,
                    &path,
                    user,
                    follow_symlinks,
                )
                .map_err(RequestFailure::from)?
                {
                    Ok(status) => FileResponse::PathStatus(status),
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::HandleStatus(HandleFileStatusRequest { handle }) => {
            match litebox_broker_core::fs::handle_status(process, handle)
                .map_err(RequestFailure::from)?
            {
                Ok(status) => Ok(FileResponse::HandleStatus(status)),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::SetTimes(SetTimesFileRequest {
            handle,
            user,
            times,
        }) => {
            match litebox_broker_core::fs::set_times(process, handle, user, &times)
                .map_err(RequestFailure::from)?
            {
                Ok(()) => Ok(FileResponse::SetTimes),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::Chdir {
            pending_child,
            dir,
            path,
            user,
        } => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::chdir(process, pending_child, dir, &path, user)? {
                    Ok(()) => FileResponse::Chdir,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::Fchdir {
            pending_child,
            handle,
            user,
        } => Ok(
            match litebox_broker_core::fs::fchdir(process, pending_child, handle, user)? {
                Ok(()) => FileResponse::Chdir,
                Err(error) => FileResponse::Failed(error),
            },
        ),
        FileRequest::GetCwd {
            pending_child,
            buffer,
        } => {
            validate_shared_buffer(buffer, SHARED_BUFFER_SLOT_SIZE)?;
            let path = litebox_broker_core::fs::getcwd(process, pending_child)?;
            Ok(
                match write_file_path_response(shared_buffers, buffer, path)? {
                    Ok(response) => FileResponse::GetCwd(response),
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::CwdStatus(pending_child) => Ok(
            match litebox_broker_core::fs::cwd_status(process, pending_child)? {
                Ok(status) => FileResponse::CwdStatus(status),
                Err(error) => FileResponse::Failed(error),
            },
        ),
        FileRequest::SetProcessExecutable(handle) => Ok(
            match litebox_broker_core::fs::set_process_executable(process, handle)? {
                Ok(()) => FileResponse::SetProcessExecutable,
                Err(error) => FileResponse::Failed(error),
            },
        ),
        FileRequest::SetCwdTimes {
            pending_child,
            user,
            times,
        } => Ok(
            match litebox_broker_core::fs::set_cwd_times(process, pending_child, user, &times)? {
                Ok(()) => FileResponse::SetTimes,
                Err(error) => FileResponse::Failed(error),
            },
        ),
        FileRequest::HandlePath(HandleFilePathRequest { handle, buffer }) => {
            validate_shared_buffer(buffer, SHARED_BUFFER_SLOT_SIZE)?;
            let path = litebox_broker_core::fs::handle_path(process, handle)
                .map_err(RequestFailure::from)?;
            Ok(
                match write_file_path_response(shared_buffers, buffer, path)? {
                    Ok(response) => FileResponse::HandlePath(response),
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        // Mapping needs a way to deliver the host shared object to the caller, which only a
        // deployment's request extension provides. Without one, files cannot be shared.
        FileRequest::Map(_) => Ok(FileResponse::Failed(FileError::NoSuchDevice)),
        FileRequest::IsTerminal(IsTerminalFileRequest { handle }) => {
            match litebox_broker_core::fs::is_terminal(process, handle)
                .map_err(RequestFailure::from)?
            {
                Ok(is_terminal) => Ok(FileResponse::IsTerminal(is_terminal)),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::TerminalControl(TerminalControlFileRequest { handle, operation }) => {
            match litebox_broker_core::fs::terminal_control(process, handle, operation)
                .map_err(RequestFailure::from)?
            {
                Ok(response) => Ok(FileResponse::TerminalControl(response)),
                Err(error) => Ok(FileResponse::Failed(error)),
            }
        }
        FileRequest::Chmod(ChmodFileRequest {
            dir,
            path,
            user,
            mode,
        }) => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::chmod(process, dir, &path, user, mode)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Chmod,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::ChmodHandle(ChmodHandleRequest { handle, user, mode }) => Ok(
            match litebox_broker_core::fs::chmod_handle(process, handle, user, mode)
                .map_err(RequestFailure::from)?
            {
                Ok(()) => FileResponse::ChmodHandle,
                Err(error) => FileResponse::Failed(error),
            },
        ),
        FileRequest::Chown(ChownFileRequest {
            dir,
            path,
            acting_user,
            user,
            group,
        }) => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::chown(process, dir, &path, acting_user, user, group)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Chown,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::Unlink(UnlinkFileRequest { dir, path, user }) => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::unlink(process, dir, &path, user)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Unlink,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::Mkdir(MkdirFileRequest {
            dir,
            path,
            user,
            mode,
        }) => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::mkdir(process, dir, &path, user, mode)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Mkdir,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::Mount(MountFileRequest { path, user }) => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::mount_in_mem(process, &path, user)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Mount,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::MoveMount(MoveMountFileRequest {
            paths,
            source_path_length,
            user,
        }) => {
            let data = read_shared_buffer(shared_buffers, paths, SHARED_BUFFER_SLOT_SIZE)?;
            let (source, target) = split_file_paths(&data, source_path_length)?;
            Ok(
                match litebox_broker_core::fs::move_mount(process, source, target, user)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::MoveMount,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::Symlink(SymlinkFileRequest {
            dir,
            buffer,
            path_length,
            user,
        }) => {
            let data = read_shared_buffer(shared_buffers, buffer, SHARED_BUFFER_SLOT_SIZE)?;
            let (linkpath, target) = split_file_paths(&data, path_length)?;
            Ok(
                match litebox_broker_core::fs::symlink(process, target, dir, linkpath, user)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Symlink,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::Rename(RenameFileRequest {
            old_dir,
            new_dir,
            paths,
            old_path_length,
            user,
        }) => {
            let data = read_shared_buffer(shared_buffers, paths, SHARED_BUFFER_SLOT_SIZE)?;
            let (old_path, new_path) = split_file_paths(&data, old_path_length)?;
            Ok(
                match litebox_broker_core::fs::rename(
                    process, old_dir, old_path, new_dir, new_path, user,
                )
                .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Rename,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::Rmdir(RmdirFileRequest { dir, path, user }) => {
            let path = read_file_path(shared_buffers, path)?;
            Ok(
                match litebox_broker_core::fs::rmdir(process, dir, &path, user)
                    .map_err(RequestFailure::from)?
                {
                    Ok(()) => FileResponse::Rmdir,
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
        FileRequest::ReadLink(ReadLinkFileRequest {
            dir,
            buffer,
            path_length,
            user,
        }) => {
            let path = read_file_path_prefix(shared_buffers, buffer, path_length)?;
            let target = litebox_broker_core::fs::read_link(process, dir, &path, user)
                .map_err(RequestFailure::from)?;
            Ok(
                match write_file_path_response(shared_buffers, buffer, target)? {
                    Ok(response) => FileResponse::ReadLink(response),
                    Err(error) => FileResponse::Failed(error),
                },
            )
        }
    }
}

fn validate_shared_buffer(buffer: SharedBufferSequence, max_length: u32) -> RequestResult<()> {
    if buffer.length() > max_length || buffer.descriptors(SHARED_BUFFER_LAYOUT).is_err() {
        return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
    }
    Ok(())
}

fn allocate_zeroed(length: usize) -> RequestResult<Vec<u8>> {
    let mut data = Vec::new();
    data.try_reserve_exact(length)
        .map_err(|_| RequestFailure::Respond(ErrorCode::OutOfMemory))?;
    data.resize(length, 0);
    Ok(data)
}

/// Returns a validated operation-scoped shared-buffer sequence as a buffer that
/// objects read into and write from.
fn shared_buffer<Memory: SharedMemory>(
    shared_buffers: &SharedBufferPool<Memory>,
    buffer: SharedBufferSequence,
    max_length: u32,
) -> RequestResult<SharedBuffer<'_>> {
    validate_shared_buffer(buffer, max_length)?;
    shared_buffers
        .buffer(buffer, buffer.length() as usize)
        .map_err(shared_buffer_access_failure)
}

/// Reads a validated operation-scoped shared-buffer sequence.
pub fn read_shared_buffer<Memory: SharedMemory>(
    shared_buffers: &SharedBufferPool<Memory>,
    buffer: SharedBufferSequence,
    max_length: u32,
) -> RequestResult<Vec<u8>> {
    validate_shared_buffer(buffer, max_length)?;
    let mut data = allocate_zeroed(buffer.length() as usize)?;
    shared_buffers
        .read_sequence(buffer, 0, &mut data)
        .map_err(shared_buffer_access_failure)?;
    Ok(data)
}

/// Platform implementation that starts execution for a broker-created process.
///
/// Once called, [`Self::launch`] owns final process retirement even when
/// launch fails. Success means process startup reached `Running`.
pub trait ProcessLauncher: Send + Sync {
    /// The broker's end of a native clone's control connection; see
    /// [`Self::deliver_child_connection`].
    type ChildConnection: Any + Send;

    /// Starts one process and waits for startup to commit or fail.
    ///
    /// The process's runner receives `image`, the memory image its parent
    /// wrote, if any.
    fn launch(
        self: Arc<Self>,
        process: Arc<BrokerProcess>,
        startup: ProcessStartupData,
        image: Option<ChildImage>,
    ) -> core::result::Result<(), BrokerError>;

    /// Creates a control connection for a native clone, and delivers the runner's end to
    /// `parent`'s runner, whose clone inherits it.
    ///
    /// Returns the broker's end and the token that `parent`'s runner redeems for its end.
    /// Unsupported by default.
    #[expect(
        unused_variables,
        reason = "default implementation does not use parent"
    )]
    fn deliver_child_connection(
        &self,
        parent: &BrokerProcess,
    ) -> core::result::Result<(Self::ChildConnection, SharedObjectToken), BrokerError> {
        Err(BrokerError::UnsupportedOperation)
    }

    /// Adopts and starts an already-created platform runner, a clone of the
    /// runner of the process `parent`.
    ///
    /// `connection` is the broker's end of the control connection that
    /// [`Self::deliver_child_connection`] created for this child, or `None` if the parent's runner
    /// never requested one.
    fn launch_existing(
        self: Arc<Self>,
        parent: ProcessKey,
        process: Arc<BrokerProcess>,
        startup: ProcessStartupData,
        runner_descriptor: Vec<u8>,
        connection: Option<Self::ChildConnection>,
    ) -> core::result::Result<(), BrokerError>;

    /// Creates an empty memory image for a pending child, which never grows
    /// past `capacity` bytes.
    fn create_image(
        &self,
        capacity: u64,
    ) -> core::result::Result<Box<dyn ProcessImage>, BrokerError>;
}

/// Handles a process operation using the configured platform launcher.
pub fn handle_process_operation<Memory, Launcher>(
    launcher: &Arc<Launcher>,
    parent: &BrokerProcess,
    operation: &BrokerOperation,
    shared_buffers: &SharedBufferPool<Memory>,
) -> Option<RequestResult<BrokerResult>>
where
    Memory: SharedMemory,
    Launcher: ProcessLauncher + ?Sized,
{
    match operation {
        BrokerOperation::Process(ProcessRequest::CreateChildConnection(child_process_id)) => Some(
            parent
                .attach_child_connection(*child_process_id, || {
                    launcher.deliver_child_connection(parent)
                })
                .map(|token| BrokerResult::Process(ProcessResponse::CreateChildConnection(token)))
                .map_err(RequestFailure::from),
        ),
        BrokerOperation::Process(ProcessRequest::StartChild(StartChildProcessRequest {
            child_process_id,
            startup,
        })) => Some(
            read_shared_buffer(shared_buffers, startup.buffer, MAX_PROCESS_BOOTSTRAP_SIZE)
                .and_then(|payload| {
                    start_child_process(
                        Arc::clone(launcher),
                        parent,
                        *child_process_id,
                        ProcessStartupData { payload },
                    )
                })
                .map(|()| BrokerResult::Process(ProcessResponse::StartChild)),
        ),
        BrokerOperation::Process(ProcessRequest::StartChildWithExistingRunner(
            StartChildWithExistingRunnerRequest {
                child_process_id,
                runner_descriptor_length,
                data,
            },
        )) => Some(
            read_shared_buffer(shared_buffers, *data, MAX_EXISTING_RUNNER_START_SIZE)
                .and_then(|combined| {
                    let descriptor_length = *runner_descriptor_length as usize;
                    if descriptor_length > MAX_RUNNER_DESCRIPTOR_SIZE as usize
                        || descriptor_length > combined.len()
                        || combined.len().saturating_sub(descriptor_length)
                            > MAX_PROCESS_BOOTSTRAP_SIZE as usize
                    {
                        return Err(RequestFailure::Respond(ErrorCode::ResourceExhausted));
                    }
                    let (runner_descriptor, payload) = combined.split_at(descriptor_length);
                    start_child_with_existing_runner(
                        Arc::clone(launcher),
                        parent,
                        *child_process_id,
                        ProcessStartupData {
                            payload: payload.to_vec(),
                        },
                        runner_descriptor.to_vec(),
                    )
                })
                .map(|()| BrokerResult::Process(ProcessResponse::StartChildWithExistingRunner)),
        ),
        BrokerOperation::Process(ProcessRequest::WriteChildMemory(WriteChildMemoryRequest {
            child_process_id,
            offset,
            data,
        })) => Some(
            write_child_memory(
                launcher.as_ref(),
                parent,
                *child_process_id,
                *offset,
                *data,
                shared_buffers,
            )
            .map(|()| BrokerResult::Process(ProcessResponse::WriteChildMemory)),
        ),
        _ => None,
    }
}

/// Writes `data` at `offset` in the pending child's memory image, copying
/// straight from shared memory when the image supports it.
fn write_child_memory<Memory, Launcher>(
    launcher: &Launcher,
    parent: &BrokerProcess,
    child_process_id: ProcessId,
    offset: u64,
    data: SharedBufferSequence,
    shared_buffers: &SharedBufferPool<Memory>,
) -> RequestResult<()>
where
    Memory: SharedMemory,
    Launcher: ProcessLauncher + ?Sized,
{
    validate_shared_buffer(data, MAX_CHILD_MEMORY_WRITE_SIZE)?;
    let ranges = shared_buffers
        .sequence_ranges(data, data.length() as usize)
        .map_err(shared_buffer_access_failure)?;
    let memory = shared_buffers.memory();
    parent.write_child_memory(
        child_process_id,
        offset,
        u64::from(data.length()),
        |capacity| launcher.create_image(capacity),
        |image| {
            let mut image_offset = offset;
            for range in ranges {
                let length = range.len();
                if let Some(result) = image.write_from_shared(image_offset, memory, range.clone()) {
                    result?;
                } else {
                    let mut buffer = allocate_zeroed(length)?;
                    memory
                        .read(range.start, &mut buffer)
                        .map_err(|error| shared_buffer_access_failure(error.into()))?;
                    image.write(image_offset, &buffer)?;
                }
                image_offset += length as u64;
            }
            Ok(())
        },
    )
}

fn start_child_process<Launcher: ProcessLauncher + ?Sized>(
    launcher: Arc<Launcher>,
    parent: &BrokerProcess,
    child_process_id: ProcessId,
    startup: ProcessStartupData,
) -> RequestResult<()> {
    if !parent.is_running() {
        return Err(RequestFailure::Abort(ErrorCode::ProtocolState));
    }
    let (process, image) = parent
        .take_child_process_with_image(child_process_id)
        .map_err(RequestFailure::from)?;
    if parent.is_cancellation_requested() {
        let _ = process.fail_start(BrokerError::PeerClosed, false, true);
        process.retire(true);
        return Err(RequestFailure::Respond(ErrorCode::PeerClosed));
    }
    launcher
        .launch(
            process,
            ProcessStartupData {
                payload: startup.payload,
            },
            image,
        )
        .map_err(RequestFailure::from)
}

fn start_child_with_existing_runner<Launcher: ProcessLauncher + ?Sized>(
    launcher: Arc<Launcher>,
    parent: &BrokerProcess,
    child_process_id: ProcessId,
    startup: ProcessStartupData,
    runner_descriptor: Vec<u8>,
) -> RequestResult<()> {
    if !parent.is_running() {
        return Err(RequestFailure::Abort(ErrorCode::ProtocolState));
    }
    let (process, connection) = parent
        .take_child_process_with_connection::<Launcher::ChildConnection>(child_process_id)
        .map_err(RequestFailure::from)?;
    if parent.is_cancellation_requested() {
        let _ = process.fail_start(BrokerError::PeerClosed, false, true);
        process.retire(true);
        return Err(RequestFailure::Respond(ErrorCode::PeerClosed));
    }
    launcher
        .launch_existing(
            parent.key(),
            process,
            startup,
            runner_descriptor,
            connection,
        )
        .map_err(RequestFailure::from)
}

fn write_shared_buffer<Memory: SharedMemory>(
    shared_buffers: &SharedBufferPool<Memory>,
    buffer: SharedBufferSequence,
    data: &[u8],
    max_length: u32,
) -> RequestResult<()> {
    validate_shared_buffer(buffer, max_length)?;
    shared_buffers
        .write_sequence(buffer, 0, data)
        .map_err(shared_buffer_access_failure)
}

fn shared_buffer_access_failure(error: SharedBufferError) -> RequestFailure {
    match error {
        SharedBufferError::Layout(_) => RequestFailure::Abort(ErrorCode::MalformedRequest),
        _ => RequestFailure::Abort(ErrorCode::Internal),
    }
}

/// Splits a buffer holding two UTF-8 strings at `first_length`.
fn split_file_paths(data: &[u8], first_length: u32) -> RequestResult<(&str, &str)> {
    let malformed = || RequestFailure::Abort(ErrorCode::MalformedRequest);
    let split = usize::try_from(first_length).map_err(|_| malformed())?;
    let first =
        core::str::from_utf8(data.get(..split).ok_or_else(malformed)?).map_err(|_| malformed())?;
    let second =
        core::str::from_utf8(data.get(split..).ok_or_else(malformed)?).map_err(|_| malformed())?;
    Ok((first, second))
}

fn read_file_path<Memory: SharedMemory>(
    shared_buffers: &SharedBufferPool<Memory>,
    buffer: SharedBufferSequence,
) -> RequestResult<alloc::string::String> {
    read_file_path_prefix(shared_buffers, buffer, buffer.length())
}

/// Reads the path held by the first `path_length` bytes of `buffer`.
fn read_file_path_prefix<Memory: SharedMemory>(
    shared_buffers: &SharedBufferPool<Memory>,
    buffer: SharedBufferSequence,
    path_length: u32,
) -> RequestResult<alloc::string::String> {
    validate_shared_buffer(buffer, SHARED_BUFFER_SLOT_SIZE)?;
    if path_length > buffer.length() {
        return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
    }
    let mut data = allocate_zeroed(path_length as usize)?;
    shared_buffers
        .read_sequence(buffer, 0, &mut data)
        .map_err(shared_buffer_access_failure)?;
    alloc::string::String::from_utf8(data)
        .map_err(|_| RequestFailure::Abort(ErrorCode::MalformedRequest))
}

/// Writes a path query's result over the request path in `buffer`.
fn write_file_path_response<Memory: SharedMemory>(
    shared_buffers: &SharedBufferPool<Memory>,
    buffer: SharedBufferSequence,
    result: FileResult<alloc::string::String>,
) -> RequestResult<FileResult<FilePathResponse>> {
    let path = match result {
        Ok(path) => path,
        Err(error) => return Ok(Err(error)),
    };
    let Ok(length) = u32::try_from(path.len()) else {
        return Ok(Err(FileError::Io));
    };
    if length > buffer.length() {
        // The path cannot be returned whole; Linux paths are bounded well below a buffer slot.
        return Ok(Err(FileError::Io));
    }
    validate_shared_buffer(buffer, SHARED_BUFFER_SLOT_SIZE)?;
    shared_buffers
        .write_sequence(buffer, 0, path.as_bytes())
        .map_err(shared_buffer_access_failure)?;
    Ok(Ok(FilePathResponse { length }))
}

fn handle_socket_request<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: SocketRequest,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<SocketResponse> {
    match request {
        SocketRequest::Create(request) => {
            let handle =
                litebox_broker_core::socket::create(process, request, Arc::clone(readiness_sink))
                    .map_err(RequestFailure::from)?;
            Ok(SocketResponse::Create(CreateSocketResponse { handle }))
        }
        SocketRequest::Connect(request) => {
            match litebox_broker_core::socket::connect(process, request.handle, request.address)
                .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(status) => {
                    Ok(SocketResponse::Connect(ConnectSocketResponse { status }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::Bind(request) => {
            match litebox_broker_core::socket::bind(process, request.handle, request.address)
                .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(local_address) => {
                    Ok(SocketResponse::Bind(BindSocketResponse { local_address }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::Listen(request) => {
            if request.backlog > MAX_TCP_LISTEN_BACKLOG {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            match litebox_broker_core::socket::listen(process, request.handle, request.backlog)
                .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(local_address) => {
                    Ok(SocketResponse::Listen(ListenSocketResponse {
                        local_address,
                    }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::Accept(request) => {
            match litebox_broker_core::socket::accept(
                process,
                request.handle,
                request.flags,
                Arc::clone(readiness_sink),
            )
            .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(accepted) => {
                    Ok(SocketResponse::Accept(AcceptSocketResponse {
                        handle: accepted.handle,
                        local_address: accepted.local_address,
                        remote_address: accepted.remote_address,
                    }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::Send(request) => {
            if request.flags.has_unsupported_bits()
                || request.buffer.length() > MAX_SOCKET_TRANSFER_SIZE
            {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let data = shared_buffer(shared_buffers, request.buffer, MAX_SOCKET_TRANSFER_SIZE)?;
            match litebox_broker_core::socket::send(process, request.handle, &data, request.flags)
                .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(sent) => {
                    let sent = sent
                        .try_into()
                        .map_err(|_| RequestFailure::Abort(ErrorCode::Internal))?;
                    Ok(SocketResponse::Send(SendSocketResponse { sent }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::SendTo(request) => {
            if request.flags.has_unsupported_bits()
                || request.buffer.length() > MAX_UDP_DATAGRAM_SIZE
            {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let data = shared_buffer(shared_buffers, request.buffer, MAX_UDP_DATAGRAM_SIZE)?;
            match litebox_broker_core::socket::send_to(
                process,
                request.handle,
                &data,
                request.flags,
                request.destination,
            )
            .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(sent) => {
                    Ok(SocketResponse::SendTo(SendToSocketResponse {
                        sent: sent
                            .try_into()
                            .map_err(|_| RequestFailure::Abort(ErrorCode::Internal))?,
                    }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::Receive(request) => {
            let peek = request.flags.contains(ReceiveFlags::PEEK);
            let peek_end = request.peek_offset.checked_add(request.buffer.length());
            let canonical_peek_length = request
                .peek_length
                .checked_sub(request.peek_offset)
                .map(|remaining| remaining.min(MAX_SOCKET_TRANSFER_SIZE));
            if request.flags.has_unsupported_bits()
                || request.buffer.length() > MAX_SOCKET_TRANSFER_SIZE
                || (!peek && (request.peek_offset != 0 || request.peek_length != 0))
                || (peek
                    && (!request.peek_offset.is_multiple_of(MAX_SOCKET_TRANSFER_SIZE)
                        || canonical_peek_length != Some(request.buffer.length())
                        || peek_end.is_none_or(|end| request.peek_length < end)
                        || request.peek_length > MAX_SOCKET_PEEK_SIZE))
            {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let mut output =
                shared_buffer(shared_buffers, request.buffer, MAX_SOCKET_TRANSFER_SIZE)?;
            match litebox_broker_core::socket::receive(
                process,
                request.handle,
                &mut output,
                request.flags,
                request.peek_offset,
                request.peek_length,
            )
            .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(received) => {
                    let response = match received {
                        litebox_broker_core::socket::PlatformStreamReceive::Received(received) => {
                            ReceiveSocketResponse::Received(
                                received
                                    .try_into()
                                    .map_err(|_| RequestFailure::Abort(ErrorCode::Internal))?,
                            )
                        }
                        litebox_broker_core::socket::PlatformStreamReceive::EndOfStream => {
                            ReceiveSocketResponse::EndOfStream
                        }
                    };
                    Ok(SocketResponse::Receive(response))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::ReceiveFrom(request) => {
            if request.flags.has_unsupported_bits()
                || request.buffer.length() > MAX_UDP_DATAGRAM_SIZE
            {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let mut output = shared_buffer(shared_buffers, request.buffer, MAX_UDP_DATAGRAM_SIZE)?;
            match litebox_broker_core::socket::receive_from(
                process,
                request.handle,
                &mut output,
                request.flags,
            )
            .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(received) => {
                    Ok(SocketResponse::ReceiveFrom(ReceiveFromSocketResponse {
                        received: received
                            .received
                            .try_into()
                            .map_err(|_| RequestFailure::Abort(ErrorCode::Internal))?,
                        datagram_length: received
                            .datagram_length
                            .try_into()
                            .map_err(|_| RequestFailure::Abort(ErrorCode::Internal))?,
                        source_address: received.source_address,
                    }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::Shutdown(request) => {
            match litebox_broker_core::socket::shutdown(process, request.handle, request.mode)
                .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(()) => Ok(SocketResponse::Shutdown),
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::SetOption(request) => {
            litebox_broker_core::socket::set_option(process, request.handle, request.value)
                .map(|()| SocketResponse::SetOption)
                .map_err(RequestFailure::from)
        }
        SocketRequest::GetOption(request) => {
            litebox_broker_core::socket::get_option(process, request.handle, request.name)
                .map(|value| {
                    SocketResponse::GetOption(
                        litebox_broker_protocol::socket::GetSocketOptionResponse { value },
                    )
                })
                .map_err(RequestFailure::from)
        }
        SocketRequest::CheckConnect(request) => {
            match litebox_broker_core::socket::check_connect(process, request.handle)
                .map_err(RequestFailure::from)?
            {
                SocketOutcome::Completed(status) => {
                    Ok(SocketResponse::CheckConnect(ConnectSocketResponse {
                        status,
                    }))
                }
                SocketOutcome::Failed(error) => Ok(SocketResponse::Failed(error)),
            }
        }
        SocketRequest::GetName(request) => {
            litebox_broker_core::socket::get_name(process, request.handle, request.peer)
                .map(|address| {
                    SocketResponse::GetName(
                        litebox_broker_protocol::socket::GetSocketNameResponse { address },
                    )
                })
                .map_err(RequestFailure::from)
        }
        SocketRequest::TakeError(request) => {
            litebox_broker_core::socket::take_error(process, request.handle)
                .map(|error| {
                    SocketResponse::TakeError(
                        litebox_broker_protocol::socket::TakeSocketErrorResponse { error },
                    )
                })
                .map_err(RequestFailure::from)
        }
        SocketRequest::SetError(request) => {
            litebox_broker_core::socket::set_error(process, request.handle, request.error)
                .map(|()| SocketResponse::SetError)
                .map_err(RequestFailure::from)
        }
    }
}

fn handle_vsock_socket_request<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: VsockSocketRequest,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<VsockSocketResponse> {
    use litebox_broker_core::vsock_socket;

    fn outcome<T>(
        outcome: SocketOutcome<T>,
        completed: impl FnOnce(T) -> VsockSocketResponse,
    ) -> VsockSocketResponse {
        match outcome {
            SocketOutcome::Completed(value) => completed(value),
            SocketOutcome::Failed(error) => VsockSocketResponse::Failed(error),
        }
    }
    let to_u32 =
        |count: usize| u32::try_from(count).map_err(|_| RequestFailure::Abort(ErrorCode::Internal));
    Ok(match request {
        VsockSocketRequest::Create(request) => {
            let handle = vsock_socket::create(process, request, Arc::clone(readiness_sink))?;
            VsockSocketResponse::Create(CreateSocketResponse { handle })
        }
        VsockSocketRequest::Bind(request) => outcome(
            vsock_socket::bind(process, request.handle, request.address)?,
            |()| VsockSocketResponse::Bind,
        ),
        VsockSocketRequest::Listen(request) => {
            if request.backlog > MAX_VSOCK_LISTEN_BACKLOG {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            outcome(
                vsock_socket::listen(process, request.handle, request.backlog)?,
                |()| VsockSocketResponse::Listen,
            )
        }
        VsockSocketRequest::Accept(request) => outcome(
            vsock_socket::accept(
                process,
                request.handle,
                request.flags,
                Arc::clone(readiness_sink),
            )?,
            |accepted| {
                VsockSocketResponse::Accept(AcceptVsockSocketResponse {
                    handle: accepted.handle,
                    remote_address: accepted.remote_address,
                })
            },
        ),
        VsockSocketRequest::Connect(request) => outcome(
            vsock_socket::connect(process, request.handle, request.address)?,
            |status| VsockSocketResponse::Connect(ConnectSocketResponse { status }),
        ),
        VsockSocketRequest::CheckConnect(request) => outcome(
            vsock_socket::check_connect(process, request.handle)?,
            |status| VsockSocketResponse::CheckConnect(ConnectSocketResponse { status }),
        ),
        VsockSocketRequest::CancelConnect(request) => outcome(
            vsock_socket::cancel_connect(process, request.handle)?,
            |()| VsockSocketResponse::CancelConnect,
        ),
        VsockSocketRequest::TakeError(request) => VsockSocketResponse::TakeError(
            litebox_broker_protocol::socket::TakeSocketErrorResponse {
                error: vsock_socket::take_error(process, request.handle)?,
            },
        ),
        VsockSocketRequest::Send(request) => {
            if request.flags.has_unsupported_bits() {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let data = shared_buffer(shared_buffers, request.buffer, MAX_SOCKET_TRANSFER_SIZE)?;
            match vsock_socket::send(process, request.handle, &data, request.flags)? {
                SocketOutcome::Completed(sent) => VsockSocketResponse::Send(SendSocketResponse {
                    sent: to_u32(sent)?,
                }),
                SocketOutcome::Failed(error) => VsockSocketResponse::Failed(error),
            }
        }
        VsockSocketRequest::Receive(request) => {
            let mut output =
                shared_buffer(shared_buffers, request.buffer, MAX_SOCKET_TRANSFER_SIZE)?;
            match vsock_socket::receive(process, request.handle, &mut output)? {
                SocketOutcome::Completed(
                    litebox_broker_core::socket::PlatformStreamReceive::Received(received),
                ) => {
                    VsockSocketResponse::Receive(ReceiveSocketResponse::Received(to_u32(received)?))
                }
                SocketOutcome::Completed(
                    litebox_broker_core::socket::PlatformStreamReceive::EndOfStream,
                ) => VsockSocketResponse::Receive(ReceiveSocketResponse::EndOfStream),
                SocketOutcome::Failed(error) => VsockSocketResponse::Failed(error),
            }
        }
        VsockSocketRequest::Shutdown(request) => outcome(
            vsock_socket::shutdown(process, request.handle, request.mode)?,
            |()| VsockSocketResponse::Shutdown,
        ),
        VsockSocketRequest::GetName(request) => {
            VsockSocketResponse::GetName(GetVsockSocketNameResponse {
                address: vsock_socket::get_name(process, request.handle, request.peer)?,
            })
        }
    })
}

fn handle_unix_socket_request<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: UnixSocketRequest,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<UnixSocketResponse> {
    use litebox_broker_core::unix_socket;

    match request {
        UnixSocketRequest::Create(request) => {
            let handle =
                unix_socket::create(process, request.socket_type, request.flags, readiness_sink)?;
            Ok(UnixSocketResponse::Create(CreateUnixSocketResponse {
                handle,
            }))
        }
        UnixSocketRequest::CreatePair(request) => {
            let (first, second) = unix_socket::create_pair(
                process,
                request.socket_type,
                request.flags,
                readiness_sink,
            )?;
            Ok(UnixSocketResponse::CreatePair(
                CreateUnixSocketPairResponse { first, second },
            ))
        }
        UnixSocketRequest::Bind(request) => {
            let address = match read_unix_socket_address(shared_buffers, request.address)? {
                Ok(address) => address,
                Err(error) => return Ok(UnixSocketResponse::Failed(error)),
            };
            Ok(unix_socket::bind(
                process,
                request.handle,
                &address,
                request.user,
                request.mode,
            )?
            .map_or_else(UnixSocketResponse::Failed, |()| UnixSocketResponse::Bind))
        }
        UnixSocketRequest::Listen(request) => {
            Ok(
                unix_socket::listen(process, request.handle, request.backlog)?
                    .map_or_else(UnixSocketResponse::Failed, |()| UnixSocketResponse::Listen),
            )
        }
        UnixSocketRequest::Connect(request) => {
            let address = match read_unix_socket_address(shared_buffers, request.address)? {
                Ok(address) => address,
                Err(error) => return Ok(UnixSocketResponse::Failed(error)),
            };
            Ok(
                unix_socket::connect(process, request.handle, &address, request.user)?
                    .map_or_else(UnixSocketResponse::Failed, |()| UnixSocketResponse::Connect),
            )
        }
        UnixSocketRequest::Accept(request) => {
            Ok(
                unix_socket::accept(process, request.handle, request.flags, readiness_sink)?
                    .map_or_else(UnixSocketResponse::Failed, |handle| {
                        UnixSocketResponse::Accept(AcceptUnixSocketResponse { handle })
                    }),
            )
        }
        UnixSocketRequest::Send(request) => {
            let buffer = shared_buffer(
                shared_buffers,
                request.buffer,
                MAX_UNIX_SOCKET_TRANSFER_SIZE,
            )?;
            let address_length = request.address_length as usize;
            if request.object_count > MAX_UNIX_SOCKET_OBJECTS {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let objects_length = request.object_count as usize * ObjectHandle::ENCODED_SIZE;
            let length = (request.buffer.length() as usize)
                .checked_sub(address_length)
                .and_then(|length| length.checked_sub(objects_length))
                .ok_or(RequestFailure::Abort(ErrorCode::MalformedRequest))?;
            let address = if address_length == 0 {
                None
            } else {
                let mut address = allocate_zeroed(address_length)?;
                buffer
                    .copy_to_slice_at(0, &mut address)
                    .map_err(|Fault| RequestFailure::Abort(ErrorCode::Internal))?;
                match UnixSocketAddress::decode(&address) {
                    Ok(address) => Some(address),
                    Err(_) => {
                        return Ok(UnixSocketResponse::Failed(UnixSocketError::InvalidArgument));
                    }
                }
            };
            let mut objects = Vec::new();
            objects
                .try_reserve_exact(request.object_count as usize)
                .map_err(|_| RequestFailure::Respond(ErrorCode::OutOfMemory))?;
            for offset in (address_length..address_length + objects_length)
                .step_by(ObjectHandle::ENCODED_SIZE)
            {
                let mut encoded = [0; ObjectHandle::ENCODED_SIZE];
                buffer
                    .copy_to_slice_at(offset, &mut encoded)
                    .map_err(|Fault| RequestFailure::Abort(ErrorCode::Internal))?;
                objects.push(ObjectHandle::decode(&encoded));
            }
            Ok(unix_socket::send(
                process,
                request.handle,
                address.as_ref(),
                &objects,
                &buffer.sub_buffer(address_length + objects_length, length),
                request.user,
                readiness_sink,
            )?
            .map_or_else(UnixSocketResponse::Failed, |sent| {
                UnixSocketResponse::Send(SendUnixSocketResponse {
                    sent: u32::try_from(sent).expect("sent bytes fit in the request"),
                })
            }))
        }
        UnixSocketRequest::Receive(request) => {
            let mut buffer = shared_buffer(
                shared_buffers,
                request.buffer,
                MAX_UNIX_SOCKET_TRANSFER_SIZE,
            )?;
            let name_size = if request.source {
                MAX_ENCODED_UNIX_SOCKET_NAME_SIZE
            } else {
                0
            };
            if request.max_objects > MAX_UNIX_SOCKET_OBJECTS {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let objects_offset = request.capacity.checked_add(name_size);
            if objects_offset
                .and_then(|offset| {
                    offset.checked_add(request.max_objects * ENCODED_TRANSFERRED_OBJECT_SIZE)
                })
                .is_none_or(|length| length > request.buffer.length())
            {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            let objects_offset = objects_offset.expect("checked above") as usize;
            // Reserved before receiving, which gives the caller handles that a
            // later failure must release.
            let mut encoded_objects = Vec::new();
            encoded_objects
                .try_reserve_exact(
                    request.max_objects as usize * ENCODED_TRANSFERRED_OBJECT_SIZE as usize,
                )
                .map_err(|_| RequestFailure::Respond(ErrorCode::OutOfMemory))?;
            let options = ReceiveOptions {
                peek: request.peek,
                source: request.source,
                nonblocking: request.nonblocking,
                max_objects: request.max_objects as usize,
            };
            let received = match unix_socket::receive(
                process,
                request.handle,
                &mut (&mut buffer).sub_buffer(0, request.capacity as usize),
                options,
                readiness_sink,
            )? {
                Ok(received) => received,
                Err(error) => return Ok(UnixSocketResponse::Failed(error)),
            };
            for object in &received.objects {
                encoded_objects.extend_from_slice(&object.encode());
            }
            let response = (|| {
                let length = u32::try_from(received.length)
                    .map_err(|_| RequestFailure::Abort(ErrorCode::Internal))?;
                let source_length = match &received.source {
                    Some(source) => {
                        let source = source
                            .encode()
                            .ok_or(RequestFailure::Abort(ErrorCode::Internal))?;
                        buffer
                            .copy_from_slice_at(received.received, &source)
                            .map_err(|Fault| RequestFailure::Abort(ErrorCode::Internal))?;
                        source.len()
                    }
                    None => 0,
                };
                buffer
                    .copy_from_slice_at(objects_offset, &encoded_objects)
                    .map_err(|Fault| RequestFailure::Abort(ErrorCode::Internal))?;
                Ok(UnixSocketResponse::Receive(ReceiveUnixSocketResponse {
                    received: u32::try_from(received.received)
                        .expect("received bytes fit the capacity"),
                    length,
                    source_length: u32::try_from(source_length).expect("encoded names fit in u32"),
                    object_count: u32::try_from(received.objects.len())
                        .expect("received objects fit the request's limit"),
                    objects_truncated: received.objects_truncated,
                }))
            })();
            if response.is_err() {
                // The caller never learns of the handles.
                for object in &received.objects {
                    let _ = process.close_object_reference(object.handle);
                }
            }
            response
        }
        UnixSocketRequest::Shutdown(request) => {
            Ok(
                unix_socket::shutdown(process, request.handle, request.mode)?
                    .map_or_else(UnixSocketResponse::Failed, |()| {
                        UnixSocketResponse::Shutdown
                    }),
            )
        }
        UnixSocketRequest::GetName(request) => {
            validate_shared_buffer(request.buffer, MAX_ENCODED_UNIX_SOCKET_NAME_SIZE)?;
            let name = match unix_socket::name(process, request.handle, request.peer)? {
                Ok(name) => name,
                Err(error) => return Ok(UnixSocketResponse::Failed(error)),
            };
            let encoded = name
                .encode()
                .ok_or(RequestFailure::Abort(ErrorCode::Internal))?;
            if encoded.len() > request.buffer.length() as usize {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            write_shared_buffer(
                shared_buffers,
                request.buffer,
                &encoded,
                MAX_ENCODED_UNIX_SOCKET_NAME_SIZE,
            )?;
            Ok(UnixSocketResponse::GetName(GetUnixSocketNameResponse {
                length: u32::try_from(encoded.len()).expect("encoded names fit in u32"),
            }))
        }
        UnixSocketRequest::SetOption(request) => {
            unix_socket::set_option(process, request.handle, request.value)?;
            Ok(UnixSocketResponse::SetOption)
        }
        UnixSocketRequest::GetOption(request) => {
            let value = unix_socket::get_option(process, request.handle, request.name)?;
            Ok(UnixSocketResponse::GetOption(GetUnixSocketOptionResponse {
                value,
            }))
        }
    }
}

/// Reads an encoded Unix socket address, reporting an undecodable one as
/// an invalid argument.
fn read_unix_socket_address<Memory: SharedMemory>(
    shared_buffers: &SharedBufferPool<Memory>,
    buffer: SharedBufferSequence,
) -> RequestResult<UnixSocketResult<UnixSocketAddress>> {
    let encoded = read_shared_buffer(shared_buffers, buffer, MAX_ENCODED_UNIX_SOCKET_ADDRESS_SIZE)?;
    Ok(UnixSocketAddress::decode(&encoded).map_err(|_| UnixSocketError::InvalidArgument))
}

/// Handles a keyed shared segment request.
fn handle_segment_request(
    process: &BrokerProcess,
    request: SegmentRequest,
) -> RequestResult<SegmentResponse> {
    use litebox_broker_core::segment;
    use litebox_broker_protocol::segment::SegmentError;

    let response = match request {
        SegmentRequest::Get(request) => segment::get(process, request)?.map(SegmentResponse::Get),
        SegmentRequest::Status(id) => segment::status(process, id)?.map(SegmentResponse::Status),
        SegmentRequest::Set(request) => {
            segment::set(process, request)?.map(|()| SegmentResponse::Set)
        }
        SegmentRequest::Remove(id) => {
            segment::remove(process, id)?.map(|()| SegmentResponse::Remove)
        }
        SegmentRequest::Info => segment::info(process)?.map(SegmentResponse::Info),
        SegmentRequest::SlotStatus(request) => {
            segment::slot_status(process, request)?.map(SegmentResponse::SlotStatus)
        }
        SegmentRequest::Attach(id) => {
            segment::attach(process, id, |_, _, _| Err(SegmentError::Unavailable))?
                .map(SegmentResponse::Attach)
        }
        SegmentRequest::Release(request) => {
            segment::release(process, request)?.map(|()| SegmentResponse::Release)
        }
    };
    Ok(response.unwrap_or_else(SegmentResponse::Failed))
}

fn handle_shared_futex_request(
    process: &BrokerProcess,
    request: SharedFutexRequest,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<SharedFutexResponse> {
    use litebox_broker_core::shared_futex;
    use litebox_broker_protocol::shared_futex::{
        CreateFutexWaiterResponse, FutexDisarmResponse, FutexWakeResponse, IssueMemoryIdResponse,
    };

    let response = match request {
        SharedFutexRequest::IssueMemoryId => shared_futex::issue_shared_memory_id(process)
            .map(|memory| SharedFutexResponse::IssueMemoryId(IssueMemoryIdResponse { memory })),
        SharedFutexRequest::CreateWaiter => {
            shared_futex::create_futex_waiter(process, readiness_sink).map(|handle| {
                SharedFutexResponse::CreateWaiter(CreateFutexWaiterResponse { handle })
            })
        }
        SharedFutexRequest::Arm(request) => {
            shared_futex::futex_arm(process, request).map(|()| SharedFutexResponse::Arm)
        }
        SharedFutexRequest::Wake(request) => shared_futex::futex_wake(process, request)
            .map(|woken| SharedFutexResponse::Wake(FutexWakeResponse { woken })),
        SharedFutexRequest::Disarm(request) => shared_futex::futex_disarm(process, request)
            .map(|woken| SharedFutexResponse::Disarm(FutexDisarmResponse { woken })),
    };
    response.map_err(RequestFailure::from)
}

fn handle_signal_request(
    process: &BrokerProcess,
    request: SignalRequest,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<SignalResponse> {
    let response = match request {
        SignalRequest::Open => {
            litebox_broker_core::signal::open(process, Arc::clone(readiness_sink))
                .map(|handle| SignalResponse::Open(OpenSignalsResponse { handle }))
        }
        SignalRequest::Send(request) => {
            litebox_broker_core::signal::send(process, request.target, request.signal)
                .map(|()| SignalResponse::Sent)
        }
        SignalRequest::Take(request) => {
            litebox_broker_core::signal::take(process, request.handle).map(SignalResponse::Take)
        }
    };
    response.map_err(RequestFailure::from)
}

fn handle_readiness_queue_request<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: ReadinessQueueRequest,
    shared_buffers: &SharedBufferPool<Memory>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> RequestResult<ReadinessQueueResponse> {
    use litebox_broker_core::readiness_queue;

    match request {
        ReadinessQueueRequest::Create => {
            let handle = readiness_queue::create(process, readiness_sink)?;
            Ok(ReadinessQueueResponse::Create(
                CreateReadinessQueueResponse { handle },
            ))
        }
        ReadinessQueueRequest::Add(request) => Ok(readiness_queue::add(
            process,
            request.queue,
            request.target,
            request.key,
            request.interest,
        )?
        .map_or_else(ReadinessQueueResponse::Failed, |()| {
            ReadinessQueueResponse::Add
        })),
        ReadinessQueueRequest::Modify(request) => Ok(readiness_queue::modify(
            process,
            request.queue,
            request.target,
            request.key,
            request.interest,
        )?
        .map_or_else(ReadinessQueueResponse::Failed, |()| {
            ReadinessQueueResponse::Modify
        })),
        ReadinessQueueRequest::Remove(request) => {
            Ok(
                readiness_queue::remove(process, request.queue, request.target, request.key)?
                    .map_or_else(ReadinessQueueResponse::Failed, |()| {
                        ReadinessQueueResponse::Remove
                    }),
            )
        }
        ReadinessQueueRequest::TakeReady(request) => {
            const MAX_LENGTH: u32 = MAX_READINESS_QUEUE_EVENTS * READY_EVENT_SIZE;
            let length = request.buffer.length();
            if length == 0 || length % READY_EVENT_SIZE != 0 {
                return Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
            }
            // Validate and allocate before taking events, which a later
            // failure would lose.
            validate_shared_buffer(request.buffer, MAX_LENGTH)?;
            let mut encoded = Vec::new();
            encoded
                .try_reserve_exact(length as usize)
                .map_err(|_| RequestFailure::Respond(ErrorCode::OutOfMemory))?;
            let events = readiness_queue::take_ready(
                process,
                request.queue,
                (length / READY_EVENT_SIZE) as usize,
            )?;
            for event in &events {
                encoded.extend_from_slice(&event.encode());
            }
            write_shared_buffer(shared_buffers, request.buffer, &encoded, MAX_LENGTH)?;
            Ok(ReadinessQueueResponse::TakeReady(TakeReadyResponse {
                count: u32::try_from(events.len()).expect("takes are bounded"),
            }))
        }
    }
}

fn handle_process_group_request(
    process: &BrokerProcess,
    request: ProcessGroupRequest,
) -> RequestResult<ProcessGroupResponse> {
    let response = match request {
        ProcessGroupRequest::Set(request) => litebox_broker_core::process_group::set(
            process,
            request.process_id,
            request.process_group,
        )
        .map(|()| ProcessGroupResponse::Set),
        ProcessGroupRequest::CreateSession(process_id) => {
            litebox_broker_core::process_group::create_session(process, process_id)
                .map(|()| ProcessGroupResponse::CreateSession)
        }
        ProcessGroupRequest::GetForegroundGroup(terminal) => {
            litebox_broker_core::process_group::get_foreground_group(process, terminal).map(
                |result| {
                    result.map_or_else(
                        ProcessGroupResponse::Failed,
                        ProcessGroupResponse::GetForegroundGroup,
                    )
                },
            )
        }
        ProcessGroupRequest::SetForegroundGroup(request) => {
            litebox_broker_core::process_group::set_foreground_group(
                process,
                request.terminal,
                request.process_group,
            )
            .map(|result| {
                result.map_or_else(ProcessGroupResponse::Failed, |()| {
                    ProcessGroupResponse::SetForegroundGroup
                })
            })
        }
        ProcessGroupRequest::SetControllingTerminal(request) => {
            litebox_broker_core::process_group::set_controlling_terminal(
                process,
                request.process_id,
                request.terminal,
            )
            .map(|result| {
                result.map_or_else(ProcessGroupResponse::Failed, |()| {
                    ProcessGroupResponse::SetControllingTerminal
                })
            })
        }
    };
    response.map_err(RequestFailure::from)
}

/// Terminal outcome after processing one broker connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionTermination {
    /// The peer cleanly closed the channel.
    PeerClosed,
    /// The peer violated the protocol.
    ProtocolViolation,
    /// Setup was rejected with a typed broker error.
    Rejected(ErrorCode),
}

#[cfg(test)]
mod tests;
