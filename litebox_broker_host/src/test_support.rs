// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker association support for tests.

use alloc::sync::Arc;
use core::convert::Infallible;

use litebox_broker_core::BrokerProcess;
use litebox_broker_protocol::{
    message::{BrokerHandshakeRequest, BrokerHandshakeResponse},
    shared_buffer::SHARED_BUFFER_POOL_SIZE,
};
use litebox_broker_transport::{
    channel::LocalSetupChannel,
    shared_memory::{HeapSharedMemory, SharedMemory},
};

use crate::{BrokerHostError, in_process};

/// Local setup endpoint for an in-process broker association, backed by
/// allocation-based shared memory.
pub struct InProcessBrokerSetup(in_process::InProcessBrokerSetup<HeapSharedMemory>);

/// Active request channel for an in-process broker association.
pub type InProcessBrokerChannel = in_process::InProcessBrokerChannel<HeapSharedMemory>;

/// Readiness sink that forwards notifications to an attached local dispatcher.
pub type InProcessReadinessSink = in_process::InProcessReadinessSink;

impl InProcessBrokerSetup {
    /// Creates an in-process association for `process`, backed by
    /// allocation-based shared memory.
    ///
    /// The local endpoint authenticates with the credential `process` was
    /// created with. As with
    /// [`in_process::InProcessBrokerSetup::with_shared_memory`], `process`
    /// must still be starting, and no other setup or connection may serve it.
    pub fn new(process: Arc<BrokerProcess>) -> Self {
        Self(in_process::InProcessBrokerSetup::with_shared_memory(
            process,
            Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE)),
        ))
    }

    /// Returns the shared memory used by both association endpoints.
    pub fn shared_memory(&self) -> Arc<dyn SharedMemory> {
        self.0.shared_memory()
    }

    /// Returns the sink that forwards broker readiness to the local endpoint.
    pub fn readiness_sink(&self) -> Arc<InProcessReadinessSink> {
        self.0.readiness_sink()
    }

    /// Activates the host association after local protocol negotiation.
    ///
    /// # Panics
    ///
    /// Panics if negotiation did not succeed or the process cannot start.
    pub fn activate(self) -> InProcessBrokerChannel {
        self.0
            .activate()
            .expect("the in-process broker association must activate")
    }
}

impl LocalSetupChannel for InProcessBrokerSetup {
    type Error = BrokerHostError<Infallible>;

    fn send_handshake_request(
        &mut self,
        request: &BrokerHandshakeRequest,
    ) -> core::result::Result<(), Self::Error> {
        self.0.send_handshake_request(request)
    }

    fn recv_handshake_response(
        &mut self,
    ) -> core::result::Result<Option<BrokerHandshakeResponse>, Self::Error> {
        self.0.recv_handshake_response()
    }
}

/// Creates shared memory backed by an ordinary allocation.
pub fn shared_memory() -> Arc<dyn SharedMemory> {
    Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE))
}

#[cfg(test)]
mod tests {
    use litebox_broker_core::{
        BrokerCoreLimits, CallerCredential, ObjectRights, PolicyEngine,
        test_support::{TestBroker, TestBrokerBuilder},
    };
    use litebox_broker_protocol::{
        BROKER_PROTOCOL_VERSION, RequestId,
        message::{BrokerOperation, BrokerRequest, BrokerResult, ThreadRequest, ThreadResponse},
    };
    use litebox_broker_transport::channel::{LocalCallChannel, LocalSetupChannel};

    use super::*;

    #[test]
    fn dropping_active_channel_releases_remaining_thread_quota() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_limits(BrokerCoreLimits::DEFAULT.with_thread_quotas(2, 2))
        .build()
        .unwrap();

        let first = active_channel(&broker);
        assert!(matches!(
            first
                .call(BrokerRequest {
                    request_id: RequestId(0),
                    operation: BrokerOperation::Thread(ThreadRequest::Create),
                })
                .unwrap()
                .result,
            BrokerResult::Thread(ThreadResponse::Create(_))
        ));
        drop(first);

        let second = active_channel(&broker);
        assert!(matches!(
            second
                .call(BrokerRequest {
                    request_id: RequestId(0),
                    operation: BrokerOperation::Thread(ThreadRequest::Create),
                })
                .unwrap()
                .result,
            BrokerResult::Thread(ThreadResponse::Create(_))
        ));
    }

    fn active_channel(broker: &TestBroker) -> InProcessBrokerChannel {
        let mut setup = InProcessBrokerSetup::new(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .unwrap(),
        );
        setup
            .send_handshake_request(&BrokerHandshakeRequest {
                protocol_version: BROKER_PROTOCOL_VERSION,
            })
            .unwrap();
        assert!(matches!(
            setup.recv_handshake_response().unwrap().unwrap(),
            BrokerHandshakeResponse::Negotiated { .. }
        ));
        setup.activate()
    }
}
