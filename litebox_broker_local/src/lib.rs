// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Portable local endpoint for broker associations.
//!
//! This crate is the in-sandbox counterpart to `litebox_broker_host`. It
//! negotiates an association, turns typed object operations into broker
//! requests, manages access to the association's shared buffers, assigns request
//! identifiers, and verifies that responses are correctly correlated. A
//! separate notification adapter receives broker-to-local readiness updates.
//!
//! The endpoint is channel-neutral. Deployments provide local channels through
//! `litebox_broker_transport`; concrete bindings such as
//! `litebox_broker_transport_linux_userland` decide how messages move.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod credential;
mod error;
mod fd;
mod fs;
mod process;
mod process_group;
mod random;
mod segment;
mod shared_futex;
mod signal;
mod thread;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fs::{FileOpenFlags, FileStatusFlags, SetStatusFlagsRequest};
use litebox_broker_protocol::message::{
    BrokerHandshakeRequest, BrokerHandshakeResponse, BrokerNotification, BrokerOperation,
    BrokerRequest, BrokerResponse, BrokerResult,
};
use litebox_broker_protocol::process::ProcessStartupData;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::security::MAX_PRESENTATION_SIZE;
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_LAYOUT, SharedBufferSequence};
use litebox_broker_protocol::{
    BROKER_PROTOCOL_VERSION, ObjectHandle, ProcessId, RequestId, ThreadId,
};
use litebox_broker_transport::channel::{
    LocalCallChannel, LocalNotificationChannel, LocalSetupChannel,
};
use litebox_broker_transport::shared_memory::{SharedBuffer, SharedBufferPool, SharedMemory};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

pub use error::{BrokerLocalError, Result};

/// Typed broker-local control adapter for broker operations.
///
/// The shared-buffer pool belongs to the broker association. Payload request
/// sequences identify operation-scoped slots managed by the caller.
pub struct BrokerLocal<Channel: LocalCallChannel> {
    channel: Channel,
    process_id: ProcessId,
    initial_thread_id: ThreadId,
    presentation: Vec<u8>,
    shared_buffers: SharedBufferPool<Arc<dyn SharedMemory>>,
    next_request_id: AtomicU64,
}

/// Broker-local receive adapter for broker-initiated asynchronous notifications.
pub struct BrokerNotifications<Channel: LocalNotificationChannel> {
    channel: Channel,
}

impl<Channel: LocalCallChannel> BrokerLocal<Channel> {
    fn new(
        channel: Channel,
        process_id: ProcessId,
        initial_thread_id: ThreadId,
        presentation: Vec<u8>,
        shared_memory: Arc<dyn SharedMemory>,
    ) -> Self {
        let shared_buffers = SharedBufferPool::new(shared_memory, SHARED_BUFFER_LAYOUT)
            .expect("broker association shared memory has an invalid size");
        Self {
            channel,
            process_id,
            initial_thread_id,
            presentation,
            shared_buffers,
            next_request_id: AtomicU64::new(0),
        }
    }

    /// Negotiates the broker protocol on `setup`, then consumes it into the
    /// active call channel and association shared memory before active requests
    /// begin.
    ///
    /// `activate` owns every deployment-specific setup step that must complete
    /// after negotiation, such as receiving shared memory and starting the
    /// active transport. Any additional endpoints activation produces, such as
    /// a notification receiver, are returned to the caller as `Activated`.
    /// Child startup data is copied from the negotiated shared-buffer pool and
    /// returned when present; the process's presentation map is copied from it
    /// too, and kept (see [`Self::presentation`]).
    ///
    /// # Panics
    ///
    /// Panics if the broker reports an unrecoverable error, returns a protocol
    /// response that does not match the negotiation request, an oversized
    /// presentation map or a payload outside the shared buffers, or setup
    /// returns shared memory with an invalid size.
    pub fn negotiate<Setup: LocalSetupChannel<Error = Channel::Error>, Activated>(
        mut setup: Setup,
        activate: impl FnOnce(
            Setup,
        ) -> core::result::Result<
            (Channel, Arc<dyn SharedMemory>, Activated),
            Channel::Error,
        >,
    ) -> Result<(Self, Option<ProcessStartupData>, Activated), Channel::Error> {
        let requested = BROKER_PROTOCOL_VERSION;
        let request = BrokerHandshakeRequest {
            protocol_version: requested,
        };
        setup
            .send_handshake_request(&request)
            .map_err(BrokerLocalError::Channel)?;
        match setup
            .recv_handshake_response()
            .map_err(BrokerLocalError::Channel)?
            .ok_or(BrokerLocalError::ChannelClosed)?
        {
            response @ BrokerHandshakeResponse::Negotiated {
                broker_protocol_version,
                process_id,
                initial_thread_id,
                presentation,
                startup,
            } => {
                assert_eq!(
                    requested, broker_protocol_version,
                    "broker returned unexpected negotiation response: {response:?}"
                );
                assert!(
                    presentation.length() as usize <= MAX_PRESENTATION_SIZE,
                    "broker returned an oversized presentation map"
                );
                let (channel, shared_memory, activated) =
                    activate(setup).map_err(BrokerLocalError::Channel)?;
                let mut local = Self::new(
                    channel,
                    process_id,
                    initial_thread_id,
                    Vec::new(),
                    shared_memory,
                );
                local.presentation = local.copy_negotiated(presentation)?;
                let startup = match startup {
                    Some(startup) => Some(ProcessStartupData {
                        payload: local.copy_negotiated(startup.buffer)?,
                    }),
                    None => None,
                };
                Ok((local, startup, activated))
            }
            BrokerHandshakeResponse::VersionMismatch { .. } => {
                Err(BrokerLocalError::Broker(ErrorCode::UnsupportedVersion))
            }
            BrokerHandshakeResponse::Error(error) => match error {
                ErrorCode::UnsupportedVersion
                | ErrorCode::PolicyDenied
                | ErrorCode::ResourceExhausted
                | ErrorCode::OutOfMemory => Err(BrokerLocalError::Broker(error)),
                ErrorCode::MalformedRequest
                | ErrorCode::ProtocolState
                | ErrorCode::UnsupportedOperation
                | ErrorCode::Internal => panic!("broker returned unrecoverable error: {error}"),
                _ => panic!("broker returned unexpected negotiation error: {error}"),
            },
        }
    }

    /// Returns the assigned process ID.
    #[must_use]
    pub const fn process_id(&self) -> ProcessId {
        self.process_id
    }

    /// Returns the broker-assigned initial thread ID.
    #[must_use]
    pub const fn initial_thread_id(&self) -> ThreadId {
        self.initial_thread_id
    }

    /// Returns the process's presentation map: bytes its launch gave every
    /// process descended from it, which the broker does not interpret.
    #[must_use]
    pub fn presentation(&self) -> &[u8] {
        &self.presentation
    }

    /// Copies bytes the broker wrote into `buffer` during negotiation.
    fn copy_negotiated(&self, buffer: SharedBufferSequence) -> Result<Vec<u8>, Channel::Error> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(buffer.length() as usize)
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::OutOfMemory))?;
        bytes.resize(buffer.length() as usize, 0);
        self.read_shared_buffer(buffer, &mut bytes);
        Ok(bytes)
    }

    /// Sends one active broker request.
    ///
    /// # Panics
    ///
    /// Panics if the broker reports an unrecoverable error or returns a protocol
    /// response that does not match an active request.
    pub(crate) fn request(
        &self,
        operation: BrokerOperation,
    ) -> Result<BrokerResult, Channel::Error> {
        let request_id = self
            .next_request_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |request_id| {
                request_id.checked_add(1)
            })
            .map(RequestId)
            .map_err(|_| BrokerLocalError::RequestIdExhausted)?;
        let BrokerResponse {
            request_id: response_id,
            result,
        } = self
            .channel
            .call(BrokerRequest {
                request_id,
                operation,
            })
            .map_err(BrokerLocalError::Channel)?;
        if response_id != request_id {
            return Err(BrokerLocalError::UnexpectedResponseId {
                expected: request_id,
                actual: response_id,
            });
        }
        match result {
            BrokerResult::Error(error) => match error {
                ErrorCode::PolicyDenied
                | ErrorCode::UnknownObject
                | ErrorCode::InvalidRights
                | ErrorCode::ResourceExhausted
                | ErrorCode::WouldBlock
                | ErrorCode::NonBlockingWouldBlock
                | ErrorCode::PeerClosed
                | ErrorCode::OutOfMemory
                | ErrorCode::TooManyOpenFiles
                | ErrorCode::InvalidArgument
                | ErrorCode::DescriptorBusy
                | ErrorCode::UnsupportedOperation => Err(BrokerLocalError::Broker(error)),
                ErrorCode::UnsupportedVersion
                | ErrorCode::MalformedRequest
                | ErrorCode::ProtocolState
                | ErrorCode::Internal => panic!("broker returned unrecoverable error: {error}"),
                _ => panic!("broker returned unsupported error: {error}"),
            },
            result => Ok(result),
        }
    }

    fn write_shared_buffer(&self, buffer: SharedBufferSequence, data: &[u8]) {
        assert_eq!(
            data.len(),
            buffer.length() as usize,
            "shared data must match its buffer sequence"
        );
        self.write_shared_buffer_at(buffer, 0, data);
    }

    fn write_shared_buffer_at(&self, buffer: SharedBufferSequence, offset: usize, data: &[u8]) {
        assert!(
            offset
                .checked_add(data.len())
                .is_some_and(|end| end <= buffer.length() as usize),
            "shared buffer sequence must cover the data"
        );
        self.shared_buffers
            .write_sequence(buffer, offset, data)
            .expect("validated shared buffer sequence must be accessible");
    }

    /// Returns the first `length` bytes of `buffer` as a buffer.
    fn shared_buffer(&self, buffer: SharedBufferSequence, length: usize) -> SharedBuffer<'_> {
        self.shared_buffers
            .buffer(buffer, length)
            .expect("shared buffer sequence must cover the bytes")
    }

    /// Copies `source` into `buffer` at `offset`, filling the rest of it.
    fn copy_to_shared_buffer(
        &self,
        buffer: SharedBufferSequence,
        offset: usize,
        source: &dyn WriteBuffer,
    ) -> Result<(), Channel::Error> {
        assert_eq!(
            offset.checked_add(source.len()),
            Some(buffer.length() as usize),
            "shared data must fill its buffer sequence"
        );
        self.shared_buffer(buffer, buffer.length() as usize)
            .copy_from_buffer_at(offset, source)?;
        Ok(())
    }

    /// Copies the first `length` bytes of `buffer` into the start of
    /// `destination`.
    fn copy_from_shared_buffer(
        &self,
        buffer: SharedBufferSequence,
        length: usize,
        destination: &mut dyn ReadBuffer,
    ) -> Result<(), Channel::Error> {
        destination.copy_from_buffer_at(0, &self.shared_buffer(buffer, length))?;
        Ok(())
    }

    fn read_shared_buffer(&self, buffer: SharedBufferSequence, destination: &mut [u8]) {
        self.read_shared_buffer_at(buffer, 0, destination);
    }

    fn read_shared_buffer_at(
        &self,
        buffer: SharedBufferSequence,
        offset: usize,
        destination: &mut [u8],
    ) {
        assert!(
            offset
                .checked_add(destination.len())
                .is_some_and(|end| end <= buffer.length() as usize),
            "shared buffer sequence must cover the destination"
        );
        self.shared_buffers
            .read_sequence(buffer, offset, destination)
            .expect("validated shared buffer sequence must be accessible");
    }

    /// Reads the broker's monotonic and wall-clock times, in that order.
    ///
    /// # Panics
    /// Panics if the response is not a clock response.
    pub fn read_clocks(
        &self,
    ) -> Result<(core::time::Duration, core::time::Duration), Channel::Error> {
        match self.request(BrokerOperation::ReadClocks)? {
            BrokerResult::ReadClocks(response) => Ok((response.monotonic, response.realtime)),
            response => panic!("unexpected broker clock response: {response:?}"),
        }
    }

    /// Checks the current readiness of a broker-owned object.
    ///
    /// # Panics
    ///
    /// Panics if the broker reports an unrecoverable error or returns a
    /// response that does not match the issued readiness request.
    pub fn check_readiness(&self, handle: ObjectHandle) -> Result<ReadinessFlags, Channel::Error> {
        match self.request(BrokerOperation::CheckReadiness(handle))? {
            BrokerResult::Readiness(readiness) => Ok(readiness),
            BrokerResult::Error(error) => Err(BrokerLocalError::Broker(error)),
            response => panic!("broker returned unexpected readiness response: {response:?}"),
        }
    }

    /// Reads the access mode and status flags of a broker-owned object.
    ///
    /// # Panics
    ///
    /// Panics if the broker reports an unrecoverable error or returns a
    /// response that does not match the issued status-flags request.
    pub fn get_status_flags(
        &self,
        handle: ObjectHandle,
    ) -> Result<FileStatusFlags, Channel::Error> {
        match self.request(BrokerOperation::GetStatusFlags(handle))? {
            BrokerResult::StatusFlags(status) => Ok(status),
            BrokerResult::Error(error) => Err(BrokerLocalError::Broker(error)),
            response => panic!("broker returned unexpected status-flags response: {response:?}"),
        }
    }

    /// Changes the status flags in `mask` of a broker-owned object to their
    /// values in `flags`.
    ///
    /// # Panics
    ///
    /// Panics if the broker reports an unrecoverable error or returns a
    /// response that does not match the issued status-flags change.
    pub fn set_status_flags(
        &self,
        handle: ObjectHandle,
        mask: FileOpenFlags,
        flags: FileOpenFlags,
    ) -> Result<(), Channel::Error> {
        match self.request(BrokerOperation::SetStatusFlags(SetStatusFlagsRequest {
            handle,
            mask,
            flags,
        }))? {
            BrokerResult::StatusFlagsSet => Ok(()),
            BrokerResult::Error(error) => Err(BrokerLocalError::Broker(error)),
            response => {
                panic!("broker returned unexpected status-flags change response: {response:?}")
            }
        }
    }

    /// Closes one broker object reference.
    ///
    /// # Panics
    ///
    /// Panics if the broker reports an unrecoverable error or returns a protocol
    /// response that does not match an object close request.
    pub fn close_object(&self, handle: ObjectHandle) -> Result<(), Channel::Error> {
        match self.request(BrokerOperation::CloseObject(handle))? {
            BrokerResult::ObjectClosed => Ok(()),
            BrokerResult::Error(error) => Err(BrokerLocalError::Broker(error)),
            response => {
                panic!("broker returned unexpected close response: {response:?}");
            }
        }
    }
}

impl<Channel: LocalNotificationChannel> BrokerNotifications<Channel> {
    /// Creates a notification receiver from an already-associated notification channel.
    pub const fn new(channel: Channel) -> Self {
        Self { channel }
    }

    /// Receives the next broker notification.
    ///
    /// Returns `Ok(None)` when the broker closed the notification channel cleanly.
    pub fn recv_notification(&mut self) -> Result<Option<BrokerNotification>, Channel::Error> {
        self.channel
            .recv_notification()
            .map_err(BrokerLocalError::Channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};
    use core::convert::Infallible;
    use litebox_broker_protocol::message::ReadinessNotification;
    use litebox_broker_protocol::readiness::ReadinessFlags;
    use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_POOL_SIZE, SharedBufferSlotIndex};
    use litebox_broker_protocol::{ObjectHandle, ProcessId, ProtocolVersion, ThreadId};
    use litebox_broker_transport::channel::LocalNotificationChannel;
    use litebox_broker_transport::shared_memory::HeapSharedMemory;
    use std::sync::Mutex;

    use crate::test_support::test_broker_local;

    fn test_process_id() -> ProcessId {
        ProcessId(1)
    }

    #[test]
    fn negotiate_runs_setup_after_response_before_active_requests() {
        let presentation = SharedBufferSequence::new(&[SharedBufferSlotIndex(1)], 3).unwrap();
        let channel = FakeControlChannel::new(
            Some(BrokerHandshakeResponse::Negotiated {
                broker_protocol_version: BROKER_PROTOCOL_VERSION,
                process_id: test_process_id(),
                initial_thread_id: ThreadId(2),
                presentation,
                startup: None,
            }),
            None,
        );
        let memory: Arc<dyn SharedMemory> =
            Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE));
        SharedBufferPool::new(Arc::clone(&memory), SHARED_BUFFER_LAYOUT)
            .unwrap()
            .write_sequence(presentation, 0, &[1, 2, 3])
            .unwrap();
        let setup_calls = Cell::new(0);
        let (local, startup, ()) = BrokerLocal::negotiate(channel, |channel| {
            assert!(channel.sent_handshake_request.is_some());
            assert!(channel.handshake_response.is_none());
            assert!(channel.sent_request.borrow().is_none());
            setup_calls.set(setup_calls.get() + 1);
            Ok((channel, memory, ()))
        })
        .unwrap();

        assert_eq!(
            local.channel.sent_handshake_request,
            Some(BrokerHandshakeRequest {
                protocol_version: BROKER_PROTOCOL_VERSION
            })
        );
        assert_eq!(setup_calls.get(), 1);
        assert!(startup.is_none());
        assert_eq!(local.process_id(), test_process_id());
        assert_eq!(local.initial_thread_id(), ThreadId(2));
        assert_eq!(local.presentation(), [1, 2, 3]);
    }

    #[test]
    fn active_requests_use_monotonic_identifiers() {
        let handle = ObjectHandle(7);
        let channel = FakeControlChannel::new(None, Some(BrokerResult::ObjectClosed));
        let local = test_broker_local(channel, noop_shared_memory());

        local.close_object(handle).unwrap();
        assert_eq!(
            local
                .channel
                .sent_request
                .borrow()
                .as_ref()
                .unwrap()
                .request_id,
            RequestId(0)
        );

        *local.channel.response.borrow_mut() = Some(BrokerResult::ObjectClosed);
        local.close_object(handle).unwrap();
        assert_eq!(
            local
                .channel
                .sent_request
                .borrow()
                .as_ref()
                .unwrap()
                .request_id,
            RequestId(1)
        );
    }

    #[test]
    fn concurrent_active_requests_use_distinct_identifiers() {
        let local = Arc::new(test_broker_local(
            ConcurrentCallChannel {
                request_ids: Mutex::new(std::vec::Vec::new()),
            },
            noop_shared_memory(),
        ));
        let callers = (0..16)
            .map(|handle| {
                let local = Arc::clone(&local);
                std::thread::spawn(move || local.close_object(ObjectHandle(handle)))
            })
            .collect::<std::vec::Vec<_>>();

        for caller in callers {
            caller.join().unwrap().unwrap();
        }
        let mut request_ids = local.channel.request_ids.lock().unwrap().clone();
        request_ids.sort();
        assert_eq!(
            request_ids,
            (0..16).map(RequestId).collect::<std::vec::Vec<_>>()
        );
    }

    #[test]
    fn active_request_rejects_mismatched_response_identifier() {
        let channel = FakeControlChannel::new(None, Some(BrokerResult::ObjectClosed));
        let local = test_broker_local(channel, noop_shared_memory());
        local.channel.response_id.set(Some(RequestId(9)));

        assert!(matches!(
            local.close_object(ObjectHandle(7)),
            Err(BrokerLocalError::UnexpectedResponseId {
                expected: RequestId(0),
                actual: RequestId(9),
            })
        ));
    }

    #[test]
    fn active_request_identifier_exhaustion_does_not_wrap() {
        let channel = FakeControlChannel::new(None, Some(BrokerResult::ObjectClosed));
        let local = test_broker_local(channel, noop_shared_memory());
        local.next_request_id.store(u64::MAX, Ordering::Relaxed);

        assert!(matches!(
            local.close_object(ObjectHandle(7)),
            Err(BrokerLocalError::RequestIdExhausted)
        ));
        assert!(local.channel.sent_request.borrow().is_none());
    }

    #[test]
    fn active_request_returns_recoverable_broker_errors() {
        for error in [ErrorCode::WouldBlock, ErrorCode::UnsupportedOperation] {
            let channel = FakeControlChannel::new(None, Some(BrokerResult::Error(error)));
            let local = test_broker_local(channel, noop_shared_memory());

            assert!(matches!(
                local.close_object(ObjectHandle(7)),
                Err(BrokerLocalError::Broker(actual)) if actual == error
            ));
        }
    }

    #[test]
    #[should_panic(expected = "broker returned unrecoverable error")]
    fn active_request_panics_on_unrecoverable_broker_error() {
        let channel = FakeControlChannel::new(None, Some(BrokerResult::Error(ErrorCode::Internal)));
        let local = test_broker_local(channel, noop_shared_memory());

        let _ = local.close_object(ObjectHandle(7));
    }

    #[test]
    fn negotiate_rejects_broker_different_version_without_setup() {
        let broker_protocol_version = ProtocolVersion(BROKER_PROTOCOL_VERSION.0 + 1);
        let channel = FakeControlChannel::new(
            Some(BrokerHandshakeResponse::Negotiated {
                broker_protocol_version,
                process_id: test_process_id(),
                initial_thread_id: ThreadId(2),
                presentation: empty_presentation(),
                startup: None,
            }),
            None,
        );
        let setup_called = Cell::new(false);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = BrokerLocal::negotiate(channel, |channel| {
                setup_called.set(true);
                Ok((channel, noop_shared_memory(), ()))
            });
        }));
        assert_panic_contains(result, "broker returned unexpected negotiation response");
        assert!(!setup_called.get());
    }

    #[test]
    fn notification_receiver_returns_broker_notifications() {
        let notification = BrokerNotification::Readiness(ReadinessNotification {
            handle: ObjectHandle(7),
            readiness: ReadinessFlags::READ,
        });
        let mut receiver = BrokerNotifications::new(FakeNotificationChannel {
            notification: Some(notification.clone()),
        });

        assert_eq!(receiver.recv_notification().unwrap(), Some(notification));
        assert_eq!(receiver.recv_notification().unwrap(), None);
    }

    #[test]
    fn negotiate_rejects_broker_unsupported_version_response() {
        let broker_protocol_version = ProtocolVersion(BROKER_PROTOCOL_VERSION.0 + 1);
        let channel = FakeControlChannel::new(
            Some(BrokerHandshakeResponse::VersionMismatch {
                broker_protocol_version,
            }),
            None,
        );

        let setup_called = Cell::new(false);
        assert!(matches!(
            BrokerLocal::negotiate(channel, |channel| {
                setup_called.set(true);
                Ok((channel, noop_shared_memory(), ()))
            }),
            Err(BrokerLocalError::Broker(ErrorCode::UnsupportedVersion))
        ));
        assert!(!setup_called.get());
    }

    #[test]
    fn negotiate_returns_resource_allocation_errors() {
        for error in [ErrorCode::ResourceExhausted, ErrorCode::OutOfMemory] {
            let channel =
                FakeControlChannel::new(Some(BrokerHandshakeResponse::Error(error)), None);
            let setup_called = Cell::new(false);

            assert!(matches!(
                BrokerLocal::negotiate(channel, |channel| {
                    setup_called.set(true);
                    Ok((channel, noop_shared_memory(), ()))
                }),
                Err(BrokerLocalError::Broker(reported)) if reported == error
            ));
            assert!(!setup_called.get());
        }
    }

    #[test]
    fn negotiate_skips_setup_before_panicking_on_unrecoverable_broker_error() {
        let channel = FakeControlChannel::new(
            Some(BrokerHandshakeResponse::Error(ErrorCode::Internal)),
            None,
        );
        let setup_called = Cell::new(false);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = BrokerLocal::negotiate(channel, |channel| {
                setup_called.set(true);
                Ok((channel, noop_shared_memory(), ()))
            });
        }));
        assert_panic_contains(result, "broker returned unrecoverable error");
        assert!(!setup_called.get());
    }

    #[test]
    fn negotiate_propagates_shared_memory_receive_error() {
        let channel = FakeControlChannel::new(
            Some(BrokerHandshakeResponse::Negotiated {
                broker_protocol_version: BROKER_PROTOCOL_VERSION,
                process_id: test_process_id(),
                initial_thread_id: ThreadId(2),
                presentation: empty_presentation(),
                startup: None,
            }),
            None,
        );

        assert!(matches!(
            BrokerLocal::<FakeControlChannel>::negotiate(channel, |_| {
                Err::<(FakeControlChannel, Arc<dyn SharedMemory>, ()), _>(
                    FakeChannelError::SharedMemoryReceive,
                )
            }),
            Err(BrokerLocalError::Channel(
                FakeChannelError::SharedMemoryReceive
            ))
        ));
    }

    #[test]
    #[should_panic(expected = "broker association shared memory has an invalid size")]
    fn negotiate_rejects_invalid_shared_memory_size() {
        let channel = FakeControlChannel::new(
            Some(BrokerHandshakeResponse::Negotiated {
                broker_protocol_version: BROKER_PROTOCOL_VERSION,
                process_id: test_process_id(),
                initial_thread_id: ThreadId(2),
                presentation: empty_presentation(),
                startup: None,
            }),
            None,
        );

        let _ = BrokerLocal::negotiate(channel, |channel| {
            Ok((
                channel,
                Arc::new(NoopSharedMemory {
                    length: litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE - 1,
                }) as Arc<dyn SharedMemory>,
                (),
            ))
        });
    }

    fn assert_panic_contains(result: std::thread::Result<()>, expected: &str) {
        let panic = result.expect_err("operation did not panic");
        let message = if let Some(message) = panic.downcast_ref::<&str>() {
            *message
        } else if let Some(message) = panic.downcast_ref::<std::string::String>() {
            message.as_str()
        } else {
            panic!("unexpected panic payload");
        };
        assert!(
            message.contains(expected),
            "panic message did not contain {expected:?}: {message}"
        );
    }

    pub(crate) struct FakeControlChannel {
        sent_handshake_request: Option<BrokerHandshakeRequest>,
        pub(crate) sent_request: RefCell<Option<BrokerRequest>>,
        handshake_response: Option<BrokerHandshakeResponse>,
        pub(crate) response: RefCell<Option<BrokerResult>>,
        response_id: Cell<Option<RequestId>>,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum FakeChannelError {
        SharedMemoryReceive,
    }

    struct NoopSharedMemory {
        length: usize,
    }

    impl SharedMemory for NoopSharedMemory {
        fn len(&self) -> usize {
            self.length
        }

        fn read(
            &self,
            _offset: usize,
            destination: &mut [u8],
        ) -> core::result::Result<(), litebox_broker_transport::shared_memory::SharedMemoryError>
        {
            destination.fill(0);
            Ok(())
        }

        fn write(
            &self,
            _offset: usize,
            _source: &[u8],
        ) -> core::result::Result<(), litebox_broker_transport::shared_memory::SharedMemoryError>
        {
            Ok(())
        }
    }

    /// The presentation map descriptor of a process whose launch has none.
    fn empty_presentation() -> SharedBufferSequence {
        SharedBufferSequence::new(&[SharedBufferSlotIndex(1)], 0).unwrap()
    }

    pub(crate) fn noop_shared_memory() -> Arc<dyn SharedMemory> {
        Arc::new(NoopSharedMemory {
            length: litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE,
        })
    }

    impl FakeControlChannel {
        pub(crate) const fn new(
            handshake_response: Option<BrokerHandshakeResponse>,
            response: Option<BrokerResult>,
        ) -> Self {
            Self {
                sent_handshake_request: None,
                sent_request: RefCell::new(None),
                handshake_response,
                response: RefCell::new(response),
                response_id: Cell::new(None),
            }
        }
    }

    impl LocalSetupChannel for FakeControlChannel {
        type Error = FakeChannelError;

        fn send_handshake_request(
            &mut self,
            request: &BrokerHandshakeRequest,
        ) -> core::result::Result<(), Self::Error> {
            self.sent_handshake_request = Some(request.clone());
            Ok(())
        }

        fn recv_handshake_response(
            &mut self,
        ) -> core::result::Result<Option<BrokerHandshakeResponse>, Self::Error> {
            Ok(self.handshake_response.take())
        }
    }

    impl LocalCallChannel for FakeControlChannel {
        type Error = FakeChannelError;

        fn call(
            &self,
            request: BrokerRequest,
        ) -> core::result::Result<BrokerResponse, Self::Error> {
            *self.sent_request.borrow_mut() = Some(request);
            let result = self
                .response
                .borrow_mut()
                .take()
                .expect("response requires a scripted result");
            Ok(BrokerResponse {
                request_id: self.response_id.get().unwrap_or_else(|| {
                    self.sent_request
                        .borrow()
                        .as_ref()
                        .expect("response requires a sent request")
                        .request_id
                }),
                result,
            })
        }
    }

    struct FakeNotificationChannel {
        notification: Option<BrokerNotification>,
    }

    struct ConcurrentCallChannel {
        request_ids: Mutex<std::vec::Vec<RequestId>>,
    }

    impl LocalCallChannel for ConcurrentCallChannel {
        type Error = Infallible;

        fn call(
            &self,
            request: BrokerRequest,
        ) -> core::result::Result<BrokerResponse, Self::Error> {
            self.request_ids.lock().unwrap().push(request.request_id);
            Ok(BrokerResponse {
                request_id: request.request_id,
                result: BrokerResult::ObjectClosed,
            })
        }
    }

    impl LocalNotificationChannel for FakeNotificationChannel {
        type Error = Infallible;

        fn recv_notification(
            &mut self,
        ) -> core::result::Result<Option<BrokerNotification>, Self::Error> {
            Ok(self.notification.take())
        }
    }
}
