// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker associations, for deployments that run the broker in
//! the same address space as LiteBox.
//!
//! The local endpoint calls the broker directly: each local call executes its
//! request on the calling thread before returning the response, and the
//! broker's readiness notifications are dispatched synchronously to the local
//! endpoint. No thread, timer, or blocking wait is needed to make progress, so
//! single-threaded deployments work.

use alloc::{boxed::Box, sync::Arc};
use core::convert::Infallible;
use core::sync::atomic::{AtomicBool, Ordering};

use litebox_broker_core::{BrokerError, BrokerProcess, CallerCredential, readiness::ReadinessSink};
use litebox_broker_protocol::{
    ObjectHandle,
    error::ErrorCode,
    message::{
        BrokerHandshakeRequest, BrokerHandshakeResponse, BrokerNotification, BrokerRequest,
        BrokerResponse, ReadinessNotification,
    },
    readiness::ReadinessFlags,
    shared_buffer::SHARED_BUFFER_LAYOUT,
};
use litebox_broker_transport::{
    channel::{HostReceive, HostSetupChannel, LocalCallChannel, LocalSetupChannel, PeerCredential},
    shared_memory::{SharedBufferPool, SharedMemory},
};
use spin::mutex::SpinMutex;

use crate::{BrokerHostAssociation, BrokerHostError};

/// Local setup endpoint for an in-process broker association.
///
/// Negotiating through it sets up the host side of the association
/// synchronously, and [`Self::activate`] turns it into an
/// [`InProcessBrokerChannel`].
///
/// A setup serves exactly one connection, for the process it was created
/// for. Once the setup ends without having produced a channel, because
/// negotiation or activation failed or it was dropped before either, it
/// fails the process's startup and retires the process, as the host does
/// with a process whose runner fails to connect.
pub struct InProcessBrokerSetup<Memory: SharedMemory> {
    process: Arc<BrokerProcess>,
    memory: Arc<Memory>,
    readiness: Arc<InProcessReadinessSink>,
    request: Option<BrokerHandshakeRequest>,
    association: Option<BrokerHostAssociation<Arc<Memory>>>,
    /// Whether [`Self::activate`] passed the process to a channel, so dropping
    /// the setup does not end it.
    activated: bool,
}

impl<Memory: SharedMemory> InProcessBrokerSetup<Memory> {
    /// Creates an in-process association for `process`, whose shared buffers
    /// both endpoints access in `memory`.
    ///
    /// The deployment binds the local endpoint to `process` by constructing
    /// it, so the endpoint authenticates with the credential `process` was
    /// created with. Negotiation fails unless `memory` has the length of the
    /// protocol's shared-buffer layout. `memory` must back only this
    /// association, since each association allocates its buffers in it
    /// independently.
    ///
    /// `process` must still be starting, and no other setup or connection may
    /// serve it: the setup takes over the process's startup, so if it ends
    /// without producing a channel, it fails that startup and retires the
    /// process.
    pub fn with_shared_memory(process: Arc<BrokerProcess>, memory: Arc<Memory>) -> Self {
        Self {
            process,
            memory,
            readiness: Arc::new(InProcessReadinessSink::default()),
            request: None,
            association: None,
            activated: false,
        }
    }

    /// Returns the shared memory used by both association endpoints.
    pub fn shared_memory(&self) -> Arc<dyn SharedMemory> {
        self.memory.clone()
    }

    /// Returns the sink that forwards broker readiness to the local endpoint.
    ///
    /// The local endpoint must [attach](InProcessReadinessSink::attach) its
    /// dispatcher before the broker publishes readiness for the process's
    /// objects, which, for objects it inherited, may happen before its first
    /// request.
    pub fn readiness_sink(&self) -> Arc<InProcessReadinessSink> {
        Arc::clone(&self.readiness)
    }

    /// Activates the host association after local protocol negotiation.
    ///
    /// Fails with [`ErrorCode::ProtocolState`] if negotiation did not succeed,
    /// or with the broker's error if the process cannot start, such as after
    /// it was killed. Either way the process is ended, as when the setup is
    /// dropped.
    pub fn activate(
        mut self,
    ) -> Result<InProcessBrokerChannel<Memory>, BrokerHostError<Infallible>> {
        // Activates the association in place and moves it only once, into
        // the channel; it is large. On failure, dropping the setup ends the
        // process.
        self.association
            .as_ref()
            .ok_or(BrokerHostError::Broker(ErrorCode::ProtocolState))?
            .activate_process()?;
        self.activated = true;
        Ok(InProcessBrokerChannel {
            association: self.association.take(),
            panicked: AtomicBool::new(false),
        })
    }
}

impl<Memory: SharedMemory> Drop for InProcessBrokerSetup<Memory> {
    fn drop(&mut self) {
        if self.activated {
            return;
        }
        // The process never connected, whether or not it negotiated. Failing
        // startup does nothing if the process already left the Starting
        // state, for example because it was killed.
        let _ = self
            .process
            .fail_start(BrokerError::PeerClosed, false, false);
        self.process.retire(true);
    }
}

impl<Memory: SharedMemory> LocalSetupChannel for InProcessBrokerSetup<Memory> {
    type Error = BrokerHostError<Infallible>;

    fn send_handshake_request(
        &mut self,
        request: &BrokerHandshakeRequest,
    ) -> core::result::Result<(), Self::Error> {
        self.request = Some(request.clone());
        Ok(())
    }

    fn recv_handshake_response(
        &mut self,
    ) -> core::result::Result<Option<BrokerHandshakeResponse>, Self::Error> {
        if self.association.is_some() {
            return Err(BrokerHostError::Broker(ErrorCode::ProtocolState));
        }
        let request = self
            .request
            .take()
            .ok_or(BrokerHostError::Broker(ErrorCode::ProtocolState))?;
        let credential = match self.process.caller_credential() {
            CallerCredential::HostGuaranteed => PeerCredential::HostGuaranteed,
            CallerCredential::Unauthenticated => PeerCredential::Unauthenticated,
            _ => return Err(BrokerHostError::Broker(ErrorCode::PolicyDenied)),
        };
        let shared_buffers = SharedBufferPool::new(Arc::clone(&self.memory), SHARED_BUFFER_LAYOUT)
            .map_err(|_| BrokerHostError::SharedBufferLayoutMismatch)?;
        let mut host_setup = InProcessHostSetup {
            credential,
            request: Some(request),
            response: None,
        };
        let readiness: Arc<dyn ReadinessSink> = self.readiness.clone();
        if let Ok(association) = crate::setup_connection(
            &self.process,
            None,
            &mut host_setup,
            Arc::new(shared_buffers),
            readiness,
            |_| Ok(()),
        )? {
            self.association = Some(association);
        }
        // A rejected setup has sent its rejection, such as a version mismatch.
        Ok(host_setup.response)
    }
}

/// Active request channel for an in-process broker association.
///
/// Each call executes its request on the calling thread, and calls fail once
/// one has unwound. Dropping the channel ends the association, failing the
/// processes its process created that are still starting.
pub struct InProcessBrokerChannel<Memory: SharedMemory> {
    association: Option<BrokerHostAssociation<Arc<Memory>>>,
    panicked: AtomicBool,
}

impl<Memory: SharedMemory> LocalCallChannel for InProcessBrokerChannel<Memory> {
    type Error = BrokerHostError<Infallible>;

    fn call(&self, request: BrokerRequest) -> core::result::Result<BrokerResponse, Self::Error> {
        // A call that unwound may have left the broker's state inconsistent.
        if self.panicked.load(Ordering::Acquire) {
            return Err(BrokerHostError::AssociationFailed);
        }
        let mut guard = InProcessCallGuard {
            panicked: &self.panicked,
            completed: false,
        };
        let mut response = None;
        let result = self
            .association
            .as_ref()
            .expect("the in-process broker association must remain active")
            .execute_request(request, |value| {
                response = Some(value.clone());
                Ok(())
            })
            .map(|()| response.expect("the in-process broker must publish one response"));
        guard.completed = true;
        result
    }
}

impl<Memory: SharedMemory> Drop for InProcessBrokerChannel<Memory> {
    fn drop(&mut self) {
        let association = self
            .association
            .take()
            .expect("the in-process broker association must be finished once");
        association.association_ending();
        // A call that unwound may have left the broker's state inconsistent.
        if self.panicked.load(Ordering::Acquire) {
            drop(association);
        } else {
            association.finish();
        }
    }
}

/// Records a call that unwinds before completing.
struct InProcessCallGuard<'a> {
    panicked: &'a AtomicBool,
    completed: bool,
}

impl Drop for InProcessCallGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.panicked.store(true, Ordering::Release);
        }
    }
}

/// Host setup endpoint that receives the local endpoint's handshake request
/// and keeps the host's last response for it.
struct InProcessHostSetup {
    credential: PeerCredential,
    request: Option<BrokerHandshakeRequest>,
    response: Option<BrokerHandshakeResponse>,
}

impl HostSetupChannel for InProcessHostSetup {
    type Error = Infallible;

    fn peer_credential(&self) -> core::result::Result<PeerCredential, Self::Error> {
        Ok(self.credential)
    }

    fn recv_handshake_request(
        &mut self,
    ) -> core::result::Result<HostReceive<BrokerHandshakeRequest>, Self::Error> {
        Ok(self
            .request
            .take()
            .map_or(HostReceive::PeerClosed, HostReceive::Message))
    }

    fn send_handshake_response(
        &mut self,
        response: &BrokerHandshakeResponse,
    ) -> core::result::Result<(), Self::Error> {
        self.response = Some(response.clone());
        Ok(())
    }
}

type NotificationDispatcher = Box<dyn Fn(BrokerNotification) + Send>;

/// Readiness sink that forwards notifications to an attached local dispatcher.
///
/// The dispatcher runs synchronously on whichever thread publishes readiness,
/// such as one executing a request, and must not call the broker.
#[derive(Default)]
pub struct InProcessReadinessSink {
    dispatcher: SpinMutex<Option<NotificationDispatcher>>,
}

impl InProcessReadinessSink {
    /// Attaches the local notification dispatcher.
    ///
    /// # Panics
    ///
    /// Panics if a dispatcher was already attached.
    pub fn attach(&self, dispatcher: impl Fn(BrokerNotification) + Send + 'static) {
        let mut attached = self.dispatcher.lock();
        assert!(
            attached.is_none(),
            "the in-process readiness sink must be attached once"
        );
        *attached = Some(Box::new(dispatcher));
    }

    /// Dispatches readiness to the attached dispatcher.
    ///
    /// # Panics
    ///
    /// Panics if no dispatcher is attached.
    fn dispatch(&self, handle: ObjectHandle, readiness: ReadinessFlags) {
        self.dispatcher
            .lock()
            .as_ref()
            .expect("the readiness sink must be attached before readiness is published")(
            BrokerNotification::Readiness(ReadinessNotification { handle, readiness }),
        );
    }
}

impl ReadinessSink for InProcessReadinessSink {
    fn max_tracked_objects(&self) -> usize {
        usize::MAX
    }

    fn publish(
        &self,
        handle: ObjectHandle,
        readiness: ReadinessFlags,
    ) -> litebox_broker_core::Result<()> {
        self.dispatch(handle, readiness);
        Ok(())
    }

    fn republish(
        &self,
        handle: ObjectHandle,
        readiness: ReadinessFlags,
    ) -> litebox_broker_core::Result<()> {
        self.dispatch(handle, readiness);
        Ok(())
    }

    fn retire(&self, _handle: ObjectHandle) {}
}
