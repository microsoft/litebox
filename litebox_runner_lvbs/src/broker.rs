// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker until LVBS has a kernel broker. It serves RDRAND and system keys.
//! Each shim (one per TA instance) has its own association.

use crate::Platform;
use alloc::sync::Arc;
use litebox::LiteBox;
use litebox_broker_core::{
    BrokerError, CallerCredential, ObjectRights, PolicyEngine,
    random::{RandomProvider, RandomProviderError},
    test_support::{TestBroker, TestBrokerBuilder},
};
use litebox_broker_host::in_process::InProcessBrokerSetup;
use litebox_broker_local::BrokerLocal;
use litebox_broker_transport::shared_memory::OnDemandSharedMemory;

const RDRAND_RETRY_ATTEMPTS: u32 = 10;

struct Rdrand;

impl RandomProvider for Rdrand {
    fn fill(&self, output: &mut [u8]) -> Result<(), RandomProviderError> {
        for chunk in output.chunks_mut(size_of::<u64>()) {
            let word = rdrand_u64().ok_or(RandomProviderError)?;
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

fn rdrand_u64() -> Option<u64> {
    for _ in 0..RDRAND_RETRY_ATTEMPTS {
        let mut word = 0;
        // Safety: `RDRAND` is available on the LVBS target CPUs. A false carry flag means random
        // data is temporarily unavailable.
        if unsafe { core::arch::x86_64::_rdrand64_step(&mut word) } == 1 {
            return Some(word);
        }
        core::hint::spin_loop();
    }
    None
}

pub(crate) fn broker(platform: &'static Platform) -> &'static TestBroker {
    static BROKER: spin::Once<TestBroker> = spin::Once::new();
    BROKER.call_once(|| {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::empty(),
        ))
        .with_random_provider(Arc::new(Rdrand))
        .build()
        .unwrap_or_else(|error| panic!("in-kernel broker: {error:?}"));
        broker
            .core
            .install_key_provider(Arc::new(platform), Some(crate::attestation::ENDORSEMENT))
            .unwrap_or_else(|error| panic!("key provider: {error:?}"));
        broker
    })
}

pub(crate) fn litebox(platform: &'static Platform) -> Result<LiteBox<Platform>, BrokerError> {
    let root = broker(platform).create_process(CallerCredential::Unauthenticated)?;
    // The association retires the process when it ends.
    let setup =
        InProcessBrokerSetup::with_shared_memory(root, Arc::new(OnDemandSharedMemory::new()));
    let readiness = setup.readiness_sink();
    let (local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
        let memory = setup.shared_memory();
        Ok((setup.activate()?, memory, ()))
    })
    .unwrap_or_else(|error| panic!("in-kernel broker negotiation: {error:?}"));
    let litebox = LiteBox::new_with_broker_local(platform, local);
    readiness.attach(litebox.broker_notification_dispatcher());
    Ok(litebox)
}
