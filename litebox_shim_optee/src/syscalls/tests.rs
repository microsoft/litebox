// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_platform_linux_userland::LinuxUserland as Platform;

#[must_use]
pub(crate) fn shim_builder() -> crate::OpteeShimBuilder<Platform> {
    let (platform, session_manager) = platform_and_session_manager();
    crate::OpteeShimBuilder::new(platform, session_manager)
}

fn platform_and_session_manager() -> (
    &'static Platform,
    &'static crate::session::SessionManager<Platform>,
) {
    static PLATFORM: spin::Once<&'static Platform> = spin::Once::new();
    static SESSION_MANAGER: once_cell::race::OnceBox<crate::session::SessionManager<Platform>> =
        once_cell::race::OnceBox::new();

    let platform = *PLATFORM.call_once(Platform::new);
    let session_manager = SESSION_MANAGER
        .get_or_init(|| alloc::boxed::Box::new(crate::session::SessionManager::new()));
    (platform, session_manager)
}

pub(crate) fn key_task() -> crate::Task<Platform> {
    use alloc::sync::Arc;
    use litebox_broker_core::key::EndorsementConfig;
    use litebox_broker_core::test_support::{TestBroker, TestBrokerBuilder};
    use litebox_broker_core::{CallerCredential, ObjectRights, PolicyEngine};
    use litebox_broker_host::in_process::InProcessBrokerSetup;
    use litebox_broker_local::BrokerLocal;
    use litebox_broker_transport::shared_memory::OnDemandSharedMemory;
    use litebox_platform::key::software::SoftwareRoots;

    static BROKER: spin::Once<TestBroker> = spin::Once::new();
    let broker = BROKER.call_once(|| {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::empty(),
        ))
        .build()
        .unwrap();
        broker
            .core
            .install_key_provider(
                Arc::new(SoftwareRoots::new(Some([0x11; 32]), Some([0x22; 32]))),
                Some(EndorsementConfig {
                    isolation_solution: *b"TEST",
                    signing_cert: &[],
                    debug: true,
                }),
            )
            .unwrap();
        broker
    });
    let root = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let setup =
        InProcessBrokerSetup::with_shared_memory(root, Arc::new(OnDemandSharedMemory::new()));
    let (local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
        let memory = setup.shared_memory();
        Ok((setup.activate()?, memory, ()))
    })
    .unwrap();
    let (platform, session_manager) = platform_and_session_manager();
    let litebox = litebox::LiteBox::new_with_broker_local(platform, local);
    let shim =
        crate::OpteeShimBuilder::new_with_litebox(platform, session_manager, litebox).build();
    let mut task = shim.0.new_test_task();
    task.ta_app_id = litebox_common_optee::TeeUuid::from_bytes(*b"0123456789abcdef");
    task
}

pub(crate) fn init_platform() -> crate::Task<Platform> {
    let shim_builder = shim_builder();
    let _litebox = shim_builder.litebox();
    shim_builder.build().0.new_test_task()
}

#[test]
fn test_cryp_random_number_generate_requires_broker() {
    let task = init_platform();
    let mut buf = [0u8; 16];
    assert_eq!(
        task.sys_cryp_random_number_generate(&mut []),
        Ok(()),
        "zero-length random generation must not require a broker"
    );
    assert_eq!(
        task.sys_cryp_random_number_generate(&mut buf),
        Err(litebox_common_optee::TeeResult::CommunicationError)
    );
    assert_eq!(buf, [0; 16]);
}

#[test]
fn test_sys_get_time_system_is_monotonic() {
    use litebox::platform::RawConstPointer as _;
    use litebox_common_optee::{TeeTime, TeeTimeCategory};

    let task = init_platform();

    let mut first = TeeTime::default();
    let first_ptr = crate::UserMutPtr::<Platform, TeeTime>::from_usize(&raw mut first as usize);
    task.sys_get_time(TeeTimeCategory::System, first_ptr)
        .expect("system time should be supported");

    let mut second = TeeTime::default();
    let second_ptr = crate::UserMutPtr::<Platform, TeeTime>::from_usize(&raw mut second as usize);
    task.sys_get_time(TeeTimeCategory::System, second_ptr)
        .expect("system time should be supported");

    // `millis` is the sub-second remainder, so always in `0..1000`.
    assert!(first.millis < 1000 && second.millis < 1000);

    let first_ms = u64::from(first.seconds) * 1000 + u64::from(first.millis);
    let second_ms = u64::from(second.seconds) * 1000 + u64::from(second.millis);
    assert!(second_ms >= first_ms, "system time went backwards");
}

#[test]
fn test_sys_map_zi_uses_bottom_up_placement() {
    use litebox_common_optee::LdelfMapFlags;
    use litebox_common_optee::PAGE_SIZE;

    let task = init_platform();
    let (header, header_cleanup) = task
        .sys_map_zi(0, PAGE_SIZE, 0, 0, LdelfMapFlags::empty())
        .expect("header mapping should succeed");
    let (image, image_cleanup) = task
        .sys_map_zi(
            0,
            PAGE_SIZE,
            PAGE_SIZE,
            2 * PAGE_SIZE,
            LdelfMapFlags::empty(),
        )
        .expect("padded image mapping should succeed");

    assert!(header < image, "OP-TEE-chosen mappings must grow upward");
    image_cleanup.run(&task);
    header_cleanup.run(&task);
}
