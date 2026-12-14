// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker, built with the test-broker builder that the shims' unit
//! tests use. The OP-TEE shim gets randomness only through a broker; this one
//! serves the hardware CSPRNG and rejects every other request.

use alloc::sync::Arc;
use litebox::LiteBox;
use litebox_broker_core::{
    CallerCredential, DeploymentSetting, ObjectRights, PolicyEngine,
    authority::Authority,
    fs::identity::{FileServiceSetting, NumericIdentityMap, Ownership},
    random::{RandomProvider, RandomProviderError},
    test_support::TestBrokerBuilder,
};
use litebox_broker_host::in_process::InProcessBrokerSetup;
use litebox_broker_local::BrokerLocal;
use litebox_broker_protocol::authority::{DomainId, Privileges};
use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE;
use litebox_broker_transport::shared_memory::HeapSharedMemory;
use litebox_platform_vm_kernel::VmKernel;

/// The domain of the owners this deployment's guests may act as.
const OWNER_DOMAIN: DomainId = DomainId(1);
/// The domain of the groups and memberships this deployment's guests may act as.
const GROUP_DOMAIN: DomainId = DomainId(2);
/// Numeric owners in [`OWNER_DOMAIN`] and groups in [`GROUP_DOMAIN`].
const IDENTITIES: NumericIdentityMap =
    NumericIdentityMap::new(OWNER_DOMAIN, GROUP_DOMAIN).expect("the domains differ");

/// The HAL's hardware CSPRNG as the broker's randomness.
struct HardwareRandom(litebox_hal::rng::Hardware);

impl RandomProvider for HardwareRandom {
    fn fill(&self, output: &mut [u8]) -> Result<(), RandomProviderError> {
        self.0.fill(output).map_err(|_| RandomProviderError)
    }
}

/// Call at most once: only one broker core may exist.
///
/// # Panics
///
/// Panics without a hardware CSPRNG, or if the broker setup fails.
pub fn litebox(platform: &'static VmKernel) -> LiteBox<VmKernel> {
    let deployment = DeploymentSetting {
        root_authority: Authority::over_domains(OWNER_DOMAIN, GROUP_DOMAIN, Privileges::all())
            .unwrap_or_else(|error| panic!("in-kernel broker authority: {error:?}")),
        // This broker serves no files.
        file_service: FileServiceSetting {
            identities: IDENTITIES,
            system: Ownership {
                owner: IDENTITIES.owner(0),
                group: IDENTITIES.group(0),
            },
            empty_archive: Ownership {
                owner: IDENTITIES.owner(1000),
                group: IDENTITIES.group(1000),
            },
        },
    };
    let broker = TestBrokerBuilder::new(
        PolicyEngine::with_unauthenticated_rights(ObjectRights::empty()),
        deployment,
    )
    .with_random_provider(Arc::new(HardwareRandom(litebox_hal::rng::hardware())))
    .build()
    .unwrap_or_else(|error| panic!("in-kernel broker: {error:?}"));
    let root = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap_or_else(|error| panic!("in-kernel broker: {error:?}"));
    let setup = InProcessBrokerSetup::with_shared_memory(
        root,
        Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE)),
    );
    let readiness = setup.readiness_sink();
    let (local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
        let memory = setup.shared_memory();
        Ok((setup.activate()?, memory, ()))
    })
    .unwrap_or_else(|error| panic!("in-kernel broker negotiation: {error:?}"));
    let litebox = LiteBox::new_with_broker_local(platform, local);
    readiness.attach(litebox.broker_notification_dispatcher());
    litebox
}
