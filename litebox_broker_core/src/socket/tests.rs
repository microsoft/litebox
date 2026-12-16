// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use crate::readiness::tests::TestReadinessSink;
use crate::test_support::{
    DatagramData, FaultingBuffer, StreamData, TestBroker, receive_data, receive_data_from,
};
use crate::{BrokerCore, CallerCredential};
use core::sync::atomic::{AtomicUsize, Ordering};
use litebox_broker_protocol::socket::{AddressFamily, IpProtocol, SocketType};
use litebox_platform::buffer::Fault;
use std::net::Ipv4Addr;
use std::sync::{Mutex as StdMutex, mpsc};
use std::time::Duration;
use std::vec;
use std::vec::Vec;

fn destination_rule(address: Ipv4Addr, port: u16) -> crate::DestinationRule {
    crate::DestinationRule::new(
        CallerCredential::Unauthenticated,
        crate::Ipv4Cidr::new(
            litebox_broker_protocol::socket::Ipv4Address(address.octets()),
            32,
        )
        .unwrap(),
        crate::DestinationPortRange::new(
            litebox_broker_protocol::socket::Port(port),
            litebox_broker_protocol::socket::Port(port),
        )
        .unwrap(),
    )
}

#[test]
fn socket_destinations_are_normalized_validated_and_routed() {
    let port = 8080;
    let unspecified = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    assert!(is_internal_socket_address(unspecified));
    let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    assert_eq!(normalize_socket_destination(unspecified), Ok(loopback));
    assert!(is_internal_socket_address(loopback));
    let loopback_alias = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), port);
    assert_eq!(
        normalize_socket_destination(loopback_alias),
        Ok(loopback_alias)
    );
    assert!(is_internal_socket_address(loopback_alias));
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, port);
    assert_eq!(normalize_socket_destination(guest), Ok(guest));
    assert!(is_internal_socket_address(guest));
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, port);
    assert_eq!(normalize_socket_destination(gateway), Ok(gateway));
    assert!(!is_internal_socket_address(gateway));
    assert_eq!(
        host_socket_destination(gateway),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    );
    let native = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), port);
    assert_eq!(normalize_socket_destination(native), Ok(native));
    assert!(!is_internal_socket_address(native));
    assert_eq!(host_socket_destination(native), native);
    for invalid in [
        Ipv4Addr::new(0, 0, 0, 1),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(240, 0, 0, 1),
        Ipv4Addr::BROADCAST,
    ] {
        assert_eq!(
            normalize_socket_destination(SocketAddrV4::new(invalid, port)),
            Err(SocketError::InvalidArgument)
        );
    }
    for ip in [Ipv4Addr::new(0, 0, 0, 1), Ipv4Addr::new(240, 0, 0, 1)] {
        let address = SocketAddrV4::new(ip, port);
        assert_eq!(
            SocketAddressing::Host.normalize_destination(address),
            Ok(address)
        );
    }
    assert_eq!(
        SocketAddressing::Host.normalize_destination(unspecified),
        Ok(loopback)
    );
    for ip in [Ipv4Addr::new(224, 0, 0, 1), Ipv4Addr::BROADCAST] {
        assert_eq!(
            SocketAddressing::Host.normalize_destination(SocketAddrV4::new(ip, port)),
            Err(SocketError::InvalidArgument)
        );
    }
}

#[test]
fn gateway_destinations_require_external_policy() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let tcp = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let udp = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 8080);

    assert_eq!(
        connect(&process, tcp, gateway),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    assert_eq!(
        send_to(&process, udp, b"x", SendFlags::NONE, Some(gateway),),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    assert!(provider.state.binds.lock().unwrap().is_empty());
    assert_eq!(provider.state.connect_calls.load(Ordering::Relaxed), 0);
    assert!(provider.state.sent.lock().unwrap().is_empty());
}

#[test]
fn gateway_destinations_reach_the_platform_untranslated() {
    let provider = Arc::new(TestSocketProvider::default());
    let tcp_rule = destination_rule(HOST_GATEWAY_IPV4_ADDRESS, 8080);
    let udp_rule = destination_rule(HOST_GATEWAY_IPV4_ADDRESS, 8080);
    let policy = crate::SocketPolicy::guest_network()
        .with_tcp_destination_rules(&[tcp_rule])
        .unwrap()
        .with_udp_destination_rules(&[udp_rule])
        .unwrap();
    let broker = test_broker_with_policy(Arc::clone(&provider) as Arc<dyn SocketProvider>, &policy);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let tcp = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let udp = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 8080);

    assert_eq!(
        connect(&process, tcp, gateway),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    assert_eq!(
        send_to(&process, udp, b"x", SendFlags::NONE, Some(gateway),),
        Ok(SocketOutcome::Completed(1))
    );
    assert_eq!(
        connect(&process, udp, gateway),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(
        provider
            .state
            .connect_destinations
            .lock()
            .unwrap()
            .as_slice(),
        [gateway, gateway]
    );
    assert_eq!(
        provider.state.send_destinations.lock().unwrap().as_slice(),
        [Some(gateway)]
    );
    assert_eq!(
        host_socket_destination(gateway),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, gateway.port())
    );
}

#[test]
fn guest_transport_port_namespaces_are_broker_wide_and_independent() {
    let ports = BrokerSocketPorts::default();
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80);

    let SocketOutcome::Completed((_, first_binding)) =
        ports.reserve(create_request(), address).unwrap()
    else {
        panic!("first TCP port binding failed");
    };
    assert!(matches!(
        ports.reserve(create_request(), address),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    let SocketOutcome::Completed((_, udp_binding)) =
        ports.reserve(create_udp_request(), address).unwrap()
    else {
        panic!("UDP port binding must be independent from TCP");
    };
    assert!(matches!(
        ports.reserve(create_udp_request(), address),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));

    drop(first_binding);
    assert!(matches!(
        ports.reserve(create_request(), address),
        Ok(SocketOutcome::Completed(_))
    ));
    assert!(matches!(
        ports.reserve(create_udp_request(), address),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    drop(udp_binding);
    assert!(matches!(
        ports.reserve(create_udp_request(), address),
        Ok(SocketOutcome::Completed(_))
    ));
}

#[test]
fn guest_binding_namespaces_support_exact_and_wildcard_guest_addresses() {
    let ports = BrokerSocketPorts::default();
    let first = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
    let second = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 8080);
    let private = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 8080);
    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080);

    let SocketOutcome::Completed((_, first_binding)) =
        ports.reserve(create_request(), first).unwrap()
    else {
        panic!("first exact port binding failed");
    };
    let SocketOutcome::Completed((_, second_binding)) =
        ports.reserve(create_request(), second).unwrap()
    else {
        panic!("second exact port binding failed");
    };
    let SocketOutcome::Completed((_, private_binding)) =
        ports.reserve(create_request(), private).unwrap()
    else {
        panic!("private exact port binding failed");
    };
    assert!(matches!(
        ports.reserve(create_request(), wildcard),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));

    drop(first_binding);
    drop(second_binding);
    drop(private_binding);
    let SocketOutcome::Completed((_, wildcard_binding)) =
        ports.reserve(create_request(), wildcard).unwrap()
    else {
        panic!("wildcard port binding failed");
    };
    assert!(matches!(
        ports.reserve(create_request(), first),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    assert!(matches!(
        ports.reserve(create_request(), private),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    let binding = GuestSocketBinding::new(&wildcard_binding);
    assert!(binding.covers(first));
    assert!(binding.covers(second));
    assert!(binding.covers(private));
    assert_eq!(
        binding.source_address_for_destination(first),
        Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080))
    );
    assert_eq!(
        binding.source_address_for_destination(second),
        Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080))
    );
    assert_eq!(
        binding.source_address_for_destination(private),
        Some(private)
    );
    let external = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 8080);
    assert_eq!(
        binding.source_address_for_destination(external),
        Some(SocketAddrV4::new(GUEST_IPV4_ADDRESS, 8080))
    );
    assert_eq!(
        GuestSocketBinding {
            guest: GuestIpv4::default(),
            local_address: private,
            transport: GuestTransport::Tcp,
            automatic: false,
            implicit: false,
        }
        .source_address_for_destination(external),
        Some(private)
    );
}

#[test]
fn exact_loopback_binding_cannot_use_an_external_route() {
    let ports = BrokerSocketPorts::default();
    let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
    let SocketOutcome::Completed((_, port_binding)) =
        ports.reserve(create_request(), loopback).unwrap()
    else {
        panic!("loopback port binding failed");
    };
    let binding = GuestSocketBinding::new(&port_binding);
    for destination in [
        SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 80),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 80),
    ] {
        assert_eq!(binding.source_address_for_destination(destination), None);
    }
}

#[test]
fn rejected_external_route_preserves_an_exact_loopback_socket() {
    let provider = Arc::new(TestSocketProvider::default());
    let gateway_rule = destination_rule(HOST_GATEWAY_IPV4_ADDRESS, 8080);
    let external_rule = destination_rule(Ipv4Addr::new(192, 0, 2, 1), 8080);
    let policy = crate::SocketPolicy::guest_network()
        .with_tcp_destination_rules(&[gateway_rule, external_rule])
        .unwrap();
    let broker = test_broker_with_policy(Arc::clone(&provider) as Arc<dyn SocketProvider>, &policy);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let socket = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let local = loopback_address();
    assert_eq!(
        bind(&process, socket, local),
        Ok(SocketOutcome::Completed(local))
    );
    for destination in [
        SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 8080),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 8080),
    ] {
        assert_eq!(
            connect(&process, socket, destination),
            Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
        );
    }
    assert_eq!(provider.state.connect_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        status(&process, socket),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(local),
            pending_error: None,
        })
    );
    assert_eq!(
        connect(&process, socket, local),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    assert_eq!(provider.state.retired_sockets.load(Ordering::Relaxed), 0);
}

#[test]
fn rejected_udp_external_routes_preserve_an_exact_loopback_socket() {
    let provider = Arc::new(TestSocketProvider::default());
    let gateway_rule = destination_rule(HOST_GATEWAY_IPV4_ADDRESS, 8080);
    let external_rule = destination_rule(Ipv4Addr::new(192, 0, 2, 1), 8080);
    let policy = crate::SocketPolicy::guest_network()
        .with_udp_destination_rules(&[gateway_rule, external_rule])
        .unwrap();
    let broker = test_broker_with_policy(Arc::clone(&provider) as Arc<dyn SocketProvider>, &policy);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let socket = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let local = loopback_address();
    assert_eq!(
        bind(&process, socket, local),
        Ok(SocketOutcome::Completed(local))
    );

    for destination in [
        SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 8080),
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 8080),
    ] {
        assert_eq!(
            send_to(&process, socket, b"x", SendFlags::NONE, Some(destination),),
            Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
        );
        assert_eq!(
            connect(&process, socket, destination),
            Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
        );
    }
    assert!(provider.state.sent.lock().unwrap().is_empty());
    assert_eq!(provider.state.connect_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        status(&process, socket),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(local),
            pending_error: None,
        })
    );
    assert_eq!(
        send_to(&process, socket, b"x", SendFlags::NONE, Some(local),),
        Ok(SocketOutcome::Completed(1))
    );
}

#[test]
fn guest_binding_validation_and_ephemeral_allocation_are_address_aware() {
    let ports = BrokerSocketPorts::default();
    for invalid_ip in [Ipv4Addr::new(192, 0, 2, 1), HOST_GATEWAY_IPV4_ADDRESS] {
        assert!(matches!(
            ports.reserve(create_request(), SocketAddrV4::new(invalid_ip, 8080)),
            Ok(SocketOutcome::Failed(SocketError::AddressNotAvailable))
        ));
    }

    let occupied = SocketAddrV4::new(Ipv4Addr::LOCALHOST, FIRST_EPHEMERAL_PORT);
    let SocketOutcome::Completed((_, occupied_binding)) =
        ports.reserve(create_request(), occupied).unwrap()
    else {
        panic!("exact port binding failed");
    };
    let SocketOutcome::Completed((wildcard, wildcard_binding)) = ports
        .reserve(
            create_request(),
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        )
        .unwrap()
    else {
        panic!("wildcard ephemeral port binding failed");
    };
    assert_eq!(wildcard.port(), FIRST_EPHEMERAL_PORT + 1);
    drop(occupied_binding);
    drop(wildcard_binding);
}

#[test]
fn provider_binding_metadata_does_not_own_the_port_binding() {
    let ports = BrokerSocketPorts::default();
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
    let SocketOutcome::Completed((_, port_binding)) =
        ports.reserve(create_request(), address).unwrap()
    else {
        panic!("port binding failed");
    };
    let binding = GuestSocketBinding::new(&port_binding);
    drop(port_binding);
    assert!(binding.is_valid());
    assert!(binding.covers(address));
    assert!(matches!(
        ports.reserve(create_request(), address),
        Ok(SocketOutcome::Completed(_))
    ));
}

#[test]
fn guest_source_lease_retains_the_original_binding_key() {
    let ports = BrokerSocketPorts::default();
    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8081);
    let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, wildcard.port());
    let private = SocketAddrV4::new(GUEST_IPV4_ADDRESS, wildcard.port());
    let SocketOutcome::Completed((_, port_binding)) =
        ports.reserve(create_request(), wildcard).unwrap()
    else {
        panic!("wildcard port binding failed");
    };
    let lease = port_binding.source_lease_for(loopback).unwrap();
    assert_eq!(lease.source_address(), loopback);
    drop(port_binding);
    assert!(matches!(
        ports.reserve(create_request(), private),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    drop(lease);
    assert!(matches!(
        ports.reserve(create_request(), wildcard),
        Ok(SocketOutcome::Completed(_))
    ));

    let exact = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8082);
    let other_exact = SocketAddrV4::new(GUEST_IPV4_ADDRESS, exact.port());
    let SocketOutcome::Completed((_, port_binding)) =
        ports.reserve(create_request(), exact).unwrap()
    else {
        panic!("exact port binding failed");
    };
    let lease = port_binding.source_lease_for(loopback_address()).unwrap();
    assert_eq!(lease.source_address(), exact);
    drop(port_binding);
    assert!(matches!(
        ports.reserve(create_request(), exact),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    assert!(matches!(
        ports.reserve(create_request(), other_exact),
        Ok(SocketOutcome::Completed(_))
    ));
    drop(lease);
    assert!(matches!(
        ports.reserve(create_request(), exact),
        Ok(SocketOutcome::Completed(_))
    ));
}

#[test]
fn guest_source_leases_release_after_the_last_owner() {
    let ports = BrokerSocketPorts::default();
    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8083);
    let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, wildcard.port());
    let private = SocketAddrV4::new(GUEST_IPV4_ADDRESS, wildcard.port());
    let SocketOutcome::Completed((_, port_binding)) =
        ports.reserve(create_request(), wildcard).unwrap()
    else {
        panic!("wildcard port binding failed");
    };
    let loopback_lease = port_binding.source_lease_for(loopback).unwrap();
    let private_lease = port_binding.source_lease_for(private).unwrap();
    assert_eq!(loopback_lease.source_address(), loopback);
    assert_eq!(private_lease.source_address(), private);

    drop(port_binding);
    drop(loopback_lease);
    assert!(matches!(
        ports.reserve(create_request(), private),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    drop(private_lease);
    assert!(matches!(
        ports.reserve(create_request(), wildcard),
        Ok(SocketOutcome::Completed(_))
    ));
}

#[derive(Clone, Default)]
pub(crate) struct TestSocketProvider {
    state: Arc<TestSocketState>,
}

#[test]
fn socket_error_queue_keeps_the_two_newest_prepended_errors() {
    let mut errors = SocketErrorQueue::default();
    errors.prepend(SocketError::NetworkUnreachable);
    errors.prepend(SocketError::ConnectionRefused);
    errors.prepend(SocketError::TimedOut);
    assert_eq!(errors.take(), Some(SocketError::TimedOut));
    assert_eq!(errors.take(), Some(SocketError::ConnectionRefused));
    assert_eq!(errors.take(), None);
    assert!(errors.is_empty());
}

#[test]
fn socket_error_queue_appends_behind_a_queued_error() {
    let mut errors = SocketErrorQueue::default();
    errors.append(QueuedSocketError::Other(SocketError::NetworkUnreachable));
    errors.append(QueuedSocketError::Other(SocketError::ConnectionRefused));
    errors.append(QueuedSocketError::Other(SocketError::TimedOut));
    assert_eq!(errors.take(), Some(SocketError::NetworkUnreachable));
    assert_eq!(errors.take(), Some(SocketError::ConnectionRefused));
    assert_eq!(errors.take(), None);
}

#[test]
fn socket_error_queue_restored_error_precedes_a_queued_one() {
    let mut errors = SocketErrorQueue::default();
    errors.append(QueuedSocketError::Other(SocketError::NetworkUnreachable));
    errors.prepend(SocketError::ConnectionRefused);
    assert_eq!(errors.take(), Some(SocketError::ConnectionRefused));
    assert_eq!(errors.take(), Some(SocketError::NetworkUnreachable));
    assert_eq!(errors.take(), None);
}

#[test]
fn socket_error_queue_takes_only_a_connection_failure() {
    let mut errors = SocketErrorQueue::default();
    errors.append(QueuedSocketError::Other(SocketError::ConnectionRefused));
    errors.append(QueuedSocketError::ConnectionFailure(
        SocketError::ConnectionRefused,
    ));
    assert_eq!(
        errors.take_connection_failure(),
        Some(SocketError::ConnectionRefused)
    );
    assert_eq!(errors.take_connection_failure(), None);
    assert_eq!(errors.take(), Some(SocketError::ConnectionRefused));
    assert_eq!(errors.take(), None);

    errors.append(QueuedSocketError::ConnectionFailure(SocketError::TimedOut));
    errors.append(QueuedSocketError::Other(SocketError::NetworkUnreachable));
    assert_eq!(
        errors.take_connection_failure(),
        Some(SocketError::TimedOut)
    );
    assert_eq!(errors.take(), Some(SocketError::NetworkUnreachable));
    assert_eq!(errors.take(), None);
}

/// The bytes a test receive copies, and what it then returns.
type TestReceive<T> = (Vec<u8>, Result<SocketOutcome<T>>);

#[derive(Default)]
struct TestSocketState {
    creates: StdMutex<std::vec::Vec<(ProcessKey, CreateSocketRequest)>>,
    closed_processes: StdMutex<std::vec::Vec<ProcessKey>>,
    sent: StdMutex<std::vec::Vec<u8>>,
    next_send_count: StdMutex<Option<usize>>,
    next_send_failure: StdMutex<Option<SocketError>>,
    connect_calls: AtomicUsize,
    connect_destinations: StdMutex<std::vec::Vec<SocketAddrV4>>,
    connect_source_addresses: StdMutex<std::vec::Vec<Option<SocketAddrV4>>>,
    send_destinations: StdMutex<std::vec::Vec<Option<SocketAddrV4>>>,
    send_egresses: StdMutex<std::vec::Vec<SocketEgressVerdict>>,
    send_calls: AtomicUsize,
    receive_calls: AtomicUsize,
    receive_from_calls: AtomicUsize,
    /// The bytes the next stream receive copies, and what it reports.
    next_stream_receive: StdMutex<Option<TestReceive<PlatformStreamReceive>>>,
    /// The bytes the next datagram receive copies, and what it reports.
    next_datagram_receive: StdMutex<Option<TestReceive<PlatformDatagramReceive>>>,
    status_calls: AtomicUsize,
    fail_status: core::sync::atomic::AtomicBool,
    status_responses: StdMutex<std::collections::VecDeque<PlatformSocketStatus>>,
    status_block: StdMutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    binds: StdMutex<std::vec::Vec<SocketAddrV4>>,
    listens: StdMutex<std::vec::Vec<u32>>,
    listen_block: StdMutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    connect_block: StdMutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    accept_failure: StdMutex<Option<TestAcceptFailure>>,
    failed_accept_readiness: StdMutex<Option<ReadinessRegistration>>,
    shutdown_calls: AtomicUsize,
    retired_sockets: AtomicUsize,
    dropped_sockets: AtomicUsize,
    retire_block: StdMutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    retained_platform_sockets: StdMutex<std::vec::Vec<Arc<TestPlatformSocket>>>,
    retain_next_socket: core::sync::atomic::AtomicBool,
    fail_create: core::sync::atomic::AtomicBool,
    fail_connect: core::sync::atomic::AtomicBool,
    fail_connect_indeterminate: core::sync::atomic::AtomicBool,
    return_unconnected_connect: core::sync::atomic::AtomicBool,
    invalid_bind_address: StdMutex<Option<TestInvalidAddress>>,
    invalid_accept_address: StdMutex<Option<TestInvalidAddress>>,
    fail_shutdown: core::sync::atomic::AtomicBool,
    tcp_option_sets: StdMutex<std::vec::Vec<SocketOptionValue>>,
    failed_readiness: StdMutex<Option<ReadinessRegistration>>,
    live_readiness: StdMutex<Option<ReadinessRegistration>>,
    /// Runs whenever a socket's readiness is read.
    readiness_hook: StdMutex<Option<std::boxed::Box<dyn Fn() + Send>>>,
    /// Holds the next datagram send or receive until released.
    transfer_block: StdMutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    queue_next_guest_connect: core::sync::atomic::AtomicBool,
    pending_accept: StdMutex<Option<PendingAcceptedConnection>>,
    /// Whether the provider reports [`SocketAddressing::Host`].
    host_addressing: core::sync::atomic::AtomicBool,
    connect_egresses: StdMutex<std::vec::Vec<SocketEgressVerdict>>,
    reject_next_connect: StdMutex<Option<SocketError>>,
    refuse_next_connect: core::sync::atomic::AtomicBool,
    /// What `local_address` reports next, instead of the socket's address.
    connect_local_addresses: StdMutex<std::collections::VecDeque<Option<SocketAddrV4>>>,
    local_address_block: StdMutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    /// The local address and peer lease of the next host connection accepted.
    next_host_accept: StdMutex<Option<(SocketAddrV4, GuestSourceLease)>>,
}

struct PendingAcceptedConnection {
    destination: SocketAddrV4,
    guest_source_lease: GuestSourceLease,
}

impl TestSocketState {
    /// Waits for release if a test holds this datagram transfer.
    fn block_transfer(&self) {
        let transfer_block = self.transfer_block.lock().unwrap().take();
        if let Some((started, release)) = transfer_block {
            started.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }
}

#[derive(Clone, Copy)]
enum TestAcceptFailure {
    Socket,
    Broker,
}

#[derive(Clone, Copy)]
enum TestInvalidAddress {
    WrongPort,
    Gateway,
    LoopbackAlias,
    ZeroPort,
}

#[derive(Clone, Copy)]
enum TestAutomaticBindOperation {
    TcpConnect,
    TcpListen,
    UdpSend,
    UdpConnect,
}

fn invalid_address(address: SocketAddrV4, kind: TestInvalidAddress) -> SocketAddrV4 {
    match kind {
        TestInvalidAddress::WrongPort => SocketAddrV4::new(
            *address.ip(),
            if address.port() == u16::MAX {
                address.port() - 1
            } else {
                address.port() + 1
            },
        ),
        TestInvalidAddress::Gateway => SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, address.port()),
        TestInvalidAddress::LoopbackAlias => {
            let ip = if *address.ip() == Ipv4Addr::LOCALHOST {
                Ipv4Addr::new(127, 0, 0, 2)
            } else {
                Ipv4Addr::LOCALHOST
            };
            SocketAddrV4::new(ip, address.port())
        }
        TestInvalidAddress::ZeroPort => SocketAddrV4::new(*address.ip(), 0),
    }
}

/// The host address [`TestSocketProvider::host`] binds a connecting stream at.
const HOST_CONNECT_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

impl TestSocketProvider {
    /// A provider that reports [`SocketAddressing::Host`], chooses each port a
    /// bind requests as 0, and binds an unbound stream as it connects, at
    /// [`HOST_CONNECT_SOURCE`].
    fn host() -> Self {
        let provider = Self::default();
        provider
            .state
            .host_addressing
            .store(true, Ordering::Relaxed);
        provider
    }

    fn reject_next_connect(&self, error: SocketError) {
        *self.state.reject_next_connect.lock().unwrap() = Some(error);
    }

    /// Fails the next connect as a host refuses it.
    fn refuse_next_connect(&self) {
        self.state
            .refuse_next_connect
            .store(true, Ordering::Relaxed);
    }

    fn accept_next_host_connection(&self, local_address: SocketAddrV4, remote: SocketAddrV4) {
        self.accept_next_host_lease(local_address, GuestSourceLease::external(remote));
    }

    fn accept_next_host_lease(&self, local_address: SocketAddrV4, lease: GuestSourceLease) {
        *self.state.next_host_accept.lock().unwrap() = Some((local_address, lease));
    }

    fn report_connect_address_once(&self, address: Option<SocketAddrV4>) {
        self.state
            .connect_local_addresses
            .lock()
            .unwrap()
            .push_back(address);
    }

    fn fail_next_create(&self) {
        self.state.fail_create.store(true, Ordering::Relaxed);
    }

    fn fail_next_connect(&self) {
        self.state.fail_connect.store(true, Ordering::Relaxed);
    }

    fn fail_next_connect_indeterminate(&self) {
        self.state
            .fail_connect_indeterminate
            .store(true, Ordering::Relaxed);
    }

    fn return_unconnected_connect_once(&self) {
        self.state
            .return_unconnected_connect
            .store(true, Ordering::Relaxed);
    }

    fn return_invalid_bind_address_once(&self, invalid_address: TestInvalidAddress) {
        *self.state.invalid_bind_address.lock().unwrap() = Some(invalid_address);
    }

    fn return_invalid_accept_address_once(&self, invalid_address: TestInvalidAddress) {
        *self.state.invalid_accept_address.lock().unwrap() = Some(invalid_address);
    }

    fn fail_next_shutdown(&self) {
        self.state.fail_shutdown.store(true, Ordering::Relaxed);
    }

    fn retain_next_socket(&self) {
        self.state.retain_next_socket.store(true, Ordering::Relaxed);
    }

    fn queue_next_guest_connect(&self) {
        self.state
            .queue_next_guest_connect
            .store(true, Ordering::Relaxed);
    }

    fn fail_next_accept(&self, failure: TestAcceptFailure) {
        *self.state.accept_failure.lock().unwrap() = Some(failure);
    }

    fn return_next_send_count(&self, count: usize) {
        *self.state.next_send_count.lock().unwrap() = Some(count);
    }

    fn fail_next_send(&self, error: SocketError) {
        *self.state.next_send_failure.lock().unwrap() = Some(error);
    }

    fn return_next_stream_receive(
        &self,
        copied: &[u8],
        received: Result<SocketOutcome<PlatformStreamReceive>>,
    ) {
        *self.state.next_stream_receive.lock().unwrap() = Some((copied.to_vec(), received));
    }

    fn return_next_datagram_receive(
        &self,
        copied: &[u8],
        received: Result<SocketOutcome<PlatformDatagramReceive>>,
    ) {
        *self.state.next_datagram_receive.lock().unwrap() = Some((copied.to_vec(), received));
    }

    fn fail_next_status(&self) {
        self.state.fail_status.store(true, Ordering::Relaxed);
    }

    fn return_next_status(
        &self,
        status: SocketConnectionStatus,
        pending_error: Option<SocketError>,
    ) {
        self.state
            .status_responses
            .lock()
            .unwrap()
            .push_back(PlatformSocketStatus {
                status,
                local_address: None,
                pending_error,
            });
    }
}

impl SocketProvider for TestSocketProvider {
    fn create(
        &self,
        process_key: ProcessKey,
        request: CreateSocketRequest,
        readiness: ReadinessRegistration,
    ) -> Result<Arc<dyn PlatformSocket>> {
        self.state
            .creates
            .lock()
            .unwrap()
            .push((process_key, request));
        if self.state.fail_create.swap(false, Ordering::Relaxed) {
            *self.state.failed_readiness.lock().unwrap() = Some(readiness);
            return Err(BrokerError::OutOfMemory);
        }
        *self.state.live_readiness.lock().unwrap() = Some(readiness.clone());
        let socket = Arc::new(TestPlatformSocket {
            state: Arc::clone(&self.state),
            readiness,
            create_request: request,
            tcp_options: StdMutex::new(TestTcpOptions::default()),
            guest_local_address: StdMutex::new(None),
            guest_binding: StdMutex::new(None),
            active: core::sync::atomic::AtomicBool::new(true),
        });
        if self.state.retain_next_socket.swap(false, Ordering::Relaxed) {
            self.state
                .retained_platform_sockets
                .lock()
                .unwrap()
                .push(Arc::clone(&socket));
        }
        Ok(socket)
    }

    fn close_process(&self, process_key: ProcessKey) {
        self.state
            .closed_processes
            .lock()
            .unwrap()
            .push(process_key);
    }

    fn addressing(&self) -> SocketAddressing {
        if self.state.host_addressing.load(Ordering::Relaxed) {
            SocketAddressing::Host
        } else {
            SocketAddressing::Isolated
        }
    }
}

struct TestPlatformSocket {
    state: Arc<TestSocketState>,
    readiness: ReadinessRegistration,
    create_request: CreateSocketRequest,
    tcp_options: StdMutex<TestTcpOptions>,
    guest_local_address: StdMutex<Option<SocketAddrV4>>,
    guest_binding: StdMutex<Option<GuestSocketBinding>>,
    active: core::sync::atomic::AtomicBool,
}

#[derive(Default)]
struct TestTcpOptions {
    no_delay: bool,
    keep_alive: bool,
    reuse_address: bool,
}

impl TestPlatformSocket {
    fn discard_pending_accept(&self) {
        if let Some(binding) = self.guest_binding.lock().unwrap().clone() {
            let mut pending = self.state.pending_accept.lock().unwrap();
            if pending
                .as_ref()
                .is_some_and(|pending| binding.covers(pending.destination))
            {
                pending.take();
            }
        }
    }

    fn accepted_socket(
        &self,
        readiness: ReadinessRegistration,
        local_address: SocketAddrV4,
    ) -> Arc<TestPlatformSocket> {
        let socket = Arc::new(TestPlatformSocket {
            state: Arc::clone(&self.state),
            readiness,
            create_request: self.create_request,
            tcp_options: StdMutex::new(TestTcpOptions::default()),
            guest_local_address: StdMutex::new(Some(local_address)),
            guest_binding: StdMutex::new(None),
            active: core::sync::atomic::AtomicBool::new(true),
        });
        if self.state.retain_next_socket.swap(false, Ordering::Relaxed) {
            self.state
                .retained_platform_sockets
                .lock()
                .unwrap()
                .push(Arc::clone(&socket));
        }
        socket
    }

    /// Copies in `data`.
    fn copy_in(&self, data: &dyn WriteBuffer) -> Result<()> {
        let mut bytes = vec![0; data.len()];
        data.copy_to_slice_at(0, &mut bytes)?;
        self.state.sent.lock().unwrap().extend_from_slice(&bytes);
        Ok(())
    }
}

impl PlatformSocket for TestPlatformSocket {
    fn bind(&self, request: SocketBindRequest) -> Result<SocketOutcome<SocketAddrV4>> {
        if self.state.host_addressing.load(Ordering::Relaxed)
            != matches!(request, SocketBindRequest::Host(_))
        {
            return Err(BrokerError::Internal);
        }
        let address = match request {
            SocketBindRequest::Isolated(binding) => {
                let address = binding.local_address();
                *self.guest_binding.lock().unwrap() = Some(binding);
                address
            }
            SocketBindRequest::Host(request) => request.address(),
        };
        let address = {
            let mut binds = self.state.binds.lock().unwrap();
            binds.push(address);
            if address.port() == 0 {
                let port = 50_000 + u16::try_from(binds.len()).unwrap();
                SocketAddrV4::new(*address.ip(), port)
            } else {
                address
            }
        };
        let bound_address = self
            .state
            .invalid_bind_address
            .lock()
            .unwrap()
            .take()
            .map_or(address, |kind| invalid_address(address, kind));
        if is_tcp(self.create_request) {
            *self.guest_local_address.lock().unwrap() = Some(bound_address);
            return Ok(SocketOutcome::Completed(bound_address));
        }
        Ok(SocketOutcome::Completed(bound_address))
    }

    fn listen(&self, backlog: u32) -> Result<SocketOutcome<SocketAddrV4>> {
        self.state.listens.lock().unwrap().push(backlog);
        let listen_block = self.state.listen_block.lock().unwrap().take();
        if let Some((started, release)) = listen_block {
            started.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        self.guest_local_address
            .lock()
            .unwrap()
            .ok_or(BrokerError::Internal)
            .map(SocketOutcome::Completed)
    }

    fn accept(
        &self,
        readiness: ReadinessRegistration,
    ) -> Result<SocketOutcome<AcceptedPlatformSocket>> {
        if let Some(failure) = self.state.accept_failure.lock().unwrap().take() {
            *self.state.failed_accept_readiness.lock().unwrap() = Some(readiness);
            return match failure {
                TestAcceptFailure::Socket => {
                    Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
                }
                TestAcceptFailure::Broker => Err(BrokerError::OutOfMemory),
            };
        }
        if let Some((local_address, guest_source_lease)) =
            self.state.next_host_accept.lock().unwrap().take()
        {
            return Ok(SocketOutcome::Completed(AcceptedPlatformSocket {
                socket: self.accepted_socket(readiness, local_address),
                local_address,
                guest_source_lease,
                original_destination: None,
            }));
        }
        if self.state.host_addressing.load(Ordering::Relaxed) {
            return Err(BrokerError::WouldBlock);
        }
        let binding = self
            .guest_binding
            .lock()
            .unwrap()
            .clone()
            .ok_or(BrokerError::Internal)?;
        let pending = {
            let mut pending = self.state.pending_accept.lock().unwrap();
            if !pending
                .as_ref()
                .is_some_and(|pending| binding.covers(pending.destination))
            {
                return Err(BrokerError::WouldBlock);
            }
            pending.take().ok_or(BrokerError::Internal)?
        };
        let local_address = self
            .state
            .invalid_accept_address
            .lock()
            .unwrap()
            .take()
            .map_or(pending.destination, |kind| {
                invalid_address(pending.destination, kind)
            });
        Ok(SocketOutcome::Completed(AcceptedPlatformSocket {
            socket: self.accepted_socket(readiness, local_address),
            local_address,
            guest_source_lease: pending.guest_source_lease,
            original_destination: None,
        }))
    }

    fn connect(
        &self,
        address: SocketAddrV4,
        guest_source_lease: Option<GuestSourceLease>,
        egress: SocketEgressVerdict,
        _original_destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        let connect_call = self.state.connect_calls.fetch_add(1, Ordering::Relaxed) + 1;
        // Core lets the provider decide egress only with host addressing.
        if !self.state.host_addressing.load(Ordering::Relaxed) {
            assert_eq!(egress, SocketEgressVerdict::Permitted);
        }
        self.state.connect_egresses.lock().unwrap().push(egress);
        let connect_block = self.state.connect_block.lock().unwrap().take();
        if let Some((started, release)) = connect_block {
            started.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        self.state
            .connect_destinations
            .lock()
            .unwrap()
            .push(address);
        self.state.connect_source_addresses.lock().unwrap().push(
            guest_source_lease
                .as_ref()
                .map(GuestSourceLease::source_address),
        );
        if let Some(error) = self.state.reject_next_connect.lock().unwrap().take() {
            return Err(PlatformConnectError::Rejected(error));
        }
        if self
            .state
            .refuse_next_connect
            .swap(false, Ordering::Relaxed)
        {
            return Ok(SocketConnectionStatus::Failed(
                SocketError::ConnectionRefused,
            ));
        }
        if self.state.fail_connect.swap(false, Ordering::Relaxed) {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        }
        if self
            .state
            .fail_connect_indeterminate
            .swap(false, Ordering::Relaxed)
        {
            return Err(PlatformConnectError::PeerIndeterminate(
                BrokerError::Internal,
            ));
        }
        if self
            .state
            .return_unconnected_connect
            .swap(false, Ordering::Relaxed)
        {
            return Ok(SocketConnectionStatus::Unconnected);
        }
        if self.state.host_addressing.load(Ordering::Relaxed) && is_tcp(self.create_request) {
            let port = 60_000 + u16::try_from(connect_call).unwrap();
            self.guest_local_address
                .lock()
                .unwrap()
                .get_or_insert(SocketAddrV4::new(HOST_CONNECT_SOURCE, port));
        }
        self.readiness.publish(ReadinessFlags::WRITE);
        if is_udp(self.create_request) {
            Ok(SocketConnectionStatus::Connected)
        } else {
            if self
                .state
                .queue_next_guest_connect
                .swap(false, Ordering::Relaxed)
            {
                let Some(guest_source_lease) = guest_source_lease else {
                    return Err(PlatformConnectError::PeerIndeterminate(
                        BrokerError::Internal,
                    ));
                };
                let mut pending = self.state.pending_accept.lock().unwrap();
                if pending.is_some() {
                    return Err(PlatformConnectError::PeerIndeterminate(
                        BrokerError::Internal,
                    ));
                }
                *pending = Some(PendingAcceptedConnection {
                    destination: address,
                    guest_source_lease,
                });
            }
            Ok(SocketConnectionStatus::Connecting)
        }
    }

    fn send(&self, data: &dyn WriteBuffer, _flags: SendFlags) -> Result<SocketOutcome<usize>> {
        self.state.send_calls.fetch_add(1, Ordering::Relaxed);
        self.copy_in(data)?;
        let sent = self
            .state
            .next_send_count
            .lock()
            .unwrap()
            .take()
            .unwrap_or(data.len());
        Ok(SocketOutcome::Completed(sent))
    }

    fn send_to(
        &self,
        data: &dyn WriteBuffer,
        _flags: SendFlags,
        destination: Option<SocketAddrV4>,
        egress: SocketEgressVerdict,
    ) -> Result<SocketOutcome<usize>> {
        self.state.send_egresses.lock().unwrap().push(egress);
        self.state.block_transfer();
        // The test platform serves no destination that policy denies.
        if egress == SocketEgressVerdict::ServedOnly {
            return Ok(SocketOutcome::Failed(SocketError::PolicyDenied));
        }
        if let Some(error) = self.state.next_send_failure.lock().unwrap().take() {
            return Ok(SocketOutcome::Failed(error));
        }
        self.state.send_calls.fetch_add(1, Ordering::Relaxed);
        self.state
            .send_destinations
            .lock()
            .unwrap()
            .push(destination);
        self.copy_in(data)?;
        let sent = self
            .state
            .next_send_count
            .lock()
            .unwrap()
            .take()
            .unwrap_or(data.len());
        Ok(SocketOutcome::Completed(sent))
    }

    fn receive(
        &self,
        _reader: ObjectHandle,
        output: &mut dyn ReadBuffer,
        _flags: ReceiveFlags,
        _peek_offset: u32,
        _peek_length: u32,
    ) -> Result<SocketOutcome<PlatformStreamReceive>> {
        self.state.receive_calls.fetch_add(1, Ordering::Relaxed);
        if let Some((copied, received)) = self.state.next_stream_receive.lock().unwrap().take() {
            output.copy_from_slice_at(0, &copied)?;
            return received;
        }
        let received = output.len().min(2);
        output.copy_from_slice_at(0, &[7, 9][..received])?;
        Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(
            received,
        )))
    }

    fn receive_from(
        &self,
        output: &mut dyn ReadBuffer,
        _flags: ReceiveFromFlags,
    ) -> Result<SocketOutcome<PlatformDatagramReceive>> {
        self.state
            .receive_from_calls
            .fetch_add(1, Ordering::Relaxed);
        self.state.block_transfer();
        if let Some((copied, received)) = self.state.next_datagram_receive.lock().unwrap().take() {
            output.copy_from_slice_at(0, &copied)?;
            return received;
        }
        let received = output.len().min(2);
        output.copy_from_slice_at(0, &[7, 9][..received])?;
        Ok(SocketOutcome::Completed(PlatformDatagramReceive {
            received,
            datagram_length: 4,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
        }))
    }

    fn shutdown(&self, mode: ShutdownMode) -> Result<SocketOutcome<()>> {
        self.state.shutdown_calls.fetch_add(1, Ordering::Relaxed);
        if self.state.fail_shutdown.swap(false, Ordering::Relaxed) {
            return Err(BrokerError::ResourceExhausted);
        }
        if mode == ShutdownMode::StopListening {
            self.discard_pending_accept();
        }
        Ok(SocketOutcome::Completed(()))
    }

    fn set_transport_option(&self, value: SocketOptionValue) -> Result<()> {
        self.state.tcp_option_sets.lock().unwrap().push(value);
        let mut options = self.tcp_options.lock().unwrap();
        match value {
            SocketOptionValue::NoDelay(value) => options.no_delay = value,
            SocketOptionValue::KeepAlive(value) => options.keep_alive = value,
            // Core forwards ReuseAddress only for host-addressed sockets.
            SocketOptionValue::ReuseAddress(value)
                if self.state.host_addressing.load(Ordering::Relaxed) =>
            {
                options.reuse_address = value;
            }
            _ => return Err(BrokerError::UnsupportedOperation),
        }
        Ok(())
    }

    fn get_transport_option(&self, name: SocketOptionName) -> Result<SocketOptionValue> {
        let options = self.tcp_options.lock().unwrap();
        match name {
            SocketOptionName::NoDelay => Ok(SocketOptionValue::NoDelay(options.no_delay)),
            SocketOptionName::KeepAlive => Ok(SocketOptionValue::KeepAlive(options.keep_alive)),
            SocketOptionName::ReuseAddress
                if self.state.host_addressing.load(Ordering::Relaxed) =>
            {
                Ok(SocketOptionValue::ReuseAddress(options.reuse_address))
            }
            _ => Err(BrokerError::UnsupportedOperation),
        }
    }

    fn local_address(&self) -> Result<Option<SocketAddrV4>> {
        let address = self
            .state
            .connect_local_addresses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(*self.guest_local_address.lock().unwrap());
        let local_address_block = self.state.local_address_block.lock().unwrap().take();
        if let Some((started, release)) = local_address_block {
            started.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        Ok(address)
    }

    fn status(&self) -> Result<PlatformSocketStatus> {
        self.state.status_calls.fetch_add(1, Ordering::Relaxed);
        let fail = self.state.fail_status.swap(false, Ordering::Relaxed);
        let status = self
            .state
            .status_responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(PlatformSocketStatus {
                status: SocketConnectionStatus::Connected,
                local_address: None,
                pending_error: None,
            });
        let status_block = self.state.status_block.lock().unwrap().take();
        if let Some((started, release)) = status_block {
            started.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        if fail {
            return Err(BrokerError::Internal);
        }
        Ok(status)
    }

    fn retire(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            self.discard_pending_accept();
            let retire_block = self.state.retire_block.lock().unwrap().take();
            if let Some((started, release)) = retire_block {
                started.send(()).unwrap();
                release.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            self.state.retired_sockets.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn readiness(&self) -> ReadinessFlags {
        if let Some(hook) = &*self.state.readiness_hook.lock().unwrap() {
            hook();
        }
        ReadinessFlags::READ | ReadinessFlags::WRITE
    }
}

impl Drop for TestPlatformSocket {
    fn drop(&mut self) {
        self.retire();
        self.state.dropped_sockets.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn zero_port_connect_fails_before_platform_dispatch() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let socket = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();

    assert_eq!(
        connect(&process, socket, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(
        provider
            .state
            .connect_source_addresses
            .lock()
            .unwrap()
            .as_slice(),
        &[]
    );
    assert_eq!(provider.state.retired_sockets.load(Ordering::Relaxed), 0);

    // A later attempt is visible as soon as it is claimed, before the connect
    // that claimed it records its result.
    let object = process
        .authorized_object(socket, ObjectRights::WRITE)
        .unwrap();
    assert_eq!(
        transport_connect(&process, &object, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider.return_next_status(SocketConnectionStatus::Connecting, None);
    assert_eq!(
        connect(
            &process,
            socket,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)
        ),
        Ok(SocketOutcome::Failed(SocketError::AlreadyInProgress))
    );
    provider.return_next_status(SocketConnectionStatus::Connecting, None);
    assert_eq!(
        connect(&process, socket, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::AlreadyInProgress))
    );
}

#[test]
fn host_connect_passes_egress_and_lets_the_platform_bind() {
    let provider = Arc::new(TestSocketProvider::host());
    let external = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443);
    let policy = crate::SocketPolicy::guest_network()
        .with_tcp_destination_rules(&[destination_rule(*external.ip(), external.port())])
        .unwrap();
    let broker = test_broker_with_policy(Arc::clone(&provider) as Arc<dyn SocketProvider>, &policy);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let readiness = Arc::new(TestReadinessSink::default());
    let socket = create(&process, create_request(), readiness.clone()).unwrap();
    let host_source = |port| SocketAddrV4::new(HOST_CONNECT_SOURCE, port);

    // Host addressing exempts no internal destination. Policy denies one that
    // no provider listener serves and that is not the host's own, which
    // leaves the stream unbound.
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 8080);
    let unruled = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 8080);
    for destination in [guest, unruled] {
        provider.reject_next_connect(SocketError::PolicyDenied);
        assert_eq!(
            connect(&process, socket, destination),
            Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
        );
        assert_eq!(get_name(&process, socket, false), Ok(None));
    }

    // The platform, not core, binds an unbound stream as it connects.
    assert_eq!(
        connect(&process, socket, external),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    assert!(provider.state.binds.lock().unwrap().is_empty());
    assert_eq!(
        get_name(&process, socket, false),
        Ok(Some(host_source(60_003)))
    );
    assert_eq!(
        provider.state.connect_egresses.lock().unwrap().as_slice(),
        [
            SocketEgressVerdict::ServedOnly,
            SocketEgressVerdict::ServedOnly,
            SocketEgressVerdict::Permitted
        ]
    );
    assert_eq!(
        provider
            .state
            .connect_source_addresses
            .lock()
            .unwrap()
            .as_slice(),
        [None; 3]
    );

    // The host refuses its own unserved address, which leaves the stream
    // unbound.
    let refused = create(&process, create_request(), readiness.clone()).unwrap();
    let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
    provider.refuse_next_connect();
    assert_eq!(
        connect(&process, refused, loopback),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(get_name(&process, refused, false), Ok(None));

    // A rejection keeps an explicit bind.
    let bound = create(&process, create_request(), readiness.clone()).unwrap();
    let explicit = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40_000);
    assert_eq!(
        bind(&process, bound, explicit),
        Ok(SocketOutcome::Completed(explicit))
    );
    provider.reject_next_connect(SocketError::PolicyDenied);
    assert_eq!(
        connect(&process, bound, unruled),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    assert_eq!(get_name(&process, bound, false), Ok(Some(explicit)));

    // A failure that leaves the peer unchanged leaves the stream unbound for
    // another attempt. A destination the rules deny still connects when the
    // provider serves it at one of the host's own addresses.
    let unchanged = create(&process, create_request(), readiness.clone()).unwrap();
    let served = SocketAddrV4::new(HOST_CONNECT_SOURCE, 8080);
    provider.fail_next_connect();
    assert_eq!(
        connect(&process, unchanged, served),
        Err(BrokerError::Internal)
    );
    assert_eq!(get_name(&process, unchanged, false), Ok(None));
    assert_eq!(
        connect(&process, unchanged, served),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    assert_eq!(
        provider.state.connect_egresses.lock().unwrap().last(),
        Some(&SocketEgressVerdict::ServedOnly)
    );
    assert_eq!(
        get_name(&process, unchanged, false),
        Ok(Some(host_source(60_007)))
    );

    // A connection that ended before core read its address has none.
    let ended = create(&process, create_request(), readiness.clone()).unwrap();
    provider.report_connect_address_once(None);
    assert_eq!(
        connect(&process, ended, external),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider.return_next_status(
        SocketConnectionStatus::Failed(SocketError::ConnectionRefused),
        None,
    );
    assert_eq!(
        check_connect(&process, ended),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(get_name(&process, ended, false), Ok(None));
    assert_eq!(provider.state.retired_sockets.load(Ordering::Relaxed), 0);

    // A host may report the unspecified IP until the connection completes;
    // core then learns the IP from the stream's status.
    let wildcard = create(&process, create_request(), readiness.clone()).unwrap();
    provider.report_connect_address_once(Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 60_009)));
    assert_eq!(
        connect(&process, wildcard, external),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(host_source(60_009)),
            pending_error: None,
        });
    assert_eq!(
        get_name(&process, wildcard, false),
        Ok(Some(host_source(60_009)))
    );
    assert_eq!(provider.state.retired_sockets.load(Ordering::Relaxed), 0);

    // Core retires a stream whose platform reports no port, a multicast IP, or
    // the limited broadcast IP, without reaching the platform again.
    for (retired, address) in (1..).zip([
        host_source(0),
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 60_011),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 60_012),
    ]) {
        let invalid = create(&process, create_request(), readiness.clone()).unwrap();
        provider.report_connect_address_once(Some(address));
        assert_eq!(
            connect(&process, invalid, external),
            Err(BrokerError::Internal)
        );
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired
        );
        let connect_calls = provider.state.connect_calls.load(Ordering::Relaxed);
        assert_eq!(
            connect(&process, invalid, external),
            Ok(SocketOutcome::Failed(SocketError::ConnectionAborted))
        );
        assert_eq!(
            provider.state.connect_calls.load(Ordering::Relaxed),
            connect_calls
        );
        process.close_object_reference(invalid).unwrap();
    }

    // Nor may the host refine an unspecified IP to the limited broadcast one.
    let unrefinable = create(&process, create_request(), readiness.clone()).unwrap();
    provider.report_connect_address_once(Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 60_013)));
    assert_eq!(
        connect(&process, unrefinable, external),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(SocketAddrV4::new(Ipv4Addr::BROADCAST, 60_013)),
            pending_error: None,
        });
    assert_eq!(status(&process, unrefinable), Err(BrokerError::Internal));
    assert_eq!(provider.state.retired_sockets.load(Ordering::Relaxed), 4);
    process.close_object_reference(unrefinable).unwrap();

    // The host must keep a stream's port.
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(host_source(60_004)),
            pending_error: None,
        });
    assert_eq!(status(&process, socket), Err(BrokerError::Internal));
    assert_eq!(provider.state.retired_sockets.load(Ordering::Relaxed), 5);
}

#[test]
fn host_datagrams_bind_on_the_host_and_pass_egress_to_the_platform() {
    let provider = Arc::new(TestSocketProvider::host());
    // A host destination may have an address that the isolated network
    // reserves.
    let external = SocketAddrV4::new(Ipv4Addr::new(240, 0, 0, 1), 53);
    let policy = crate::SocketPolicy::guest_network()
        .with_udp_destination_rules(&[destination_rule(*external.ip(), external.port())])
        .unwrap();
    let broker = test_broker_with_policy(Arc::clone(&provider) as Arc<dyn SocketProvider>, &policy);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let socket = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();

    // The transport implements ReuseAddress.
    assert_eq!(
        set_option(&process, socket, SocketOptionValue::ReuseAddress(true)),
        Ok(())
    );
    assert_eq!(
        provider.state.tcp_option_sets.lock().unwrap().as_slice(),
        [SocketOptionValue::ReuseAddress(true)]
    );

    // Host addressing exempts no internal destination, and a destination the
    // rules deny may still be served, so an unbound socket binds on the host
    // and the platform decides.
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 8080);
    assert_eq!(
        send_to(&process, socket, b"x", SendFlags::NONE, Some(guest)),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 50_001);
    assert_eq!(
        provider.state.binds.lock().unwrap().as_slice(),
        [SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)]
    );
    assert_eq!(get_name(&process, socket, false), Ok(Some(wildcard)));
    assert_eq!(
        send_to(&process, socket, b"x", SendFlags::NONE, Some(external)),
        Ok(SocketOutcome::Completed(1))
    );
    assert_eq!(
        provider.state.send_egresses.lock().unwrap().as_slice(),
        [
            SocketEgressVerdict::ServedOnly,
            SocketEgressVerdict::Permitted
        ]
    );

    // The host chooses the source of a connected socket, which the socket
    // adopts at the connect, and status reports.
    let host_local = SocketAddrV4::new(HOST_CONNECT_SOURCE, wildcard.port());
    provider.report_connect_address_once(Some(host_local));
    assert_eq!(
        connect(&process, socket, external),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(get_name(&process, socket, false), Ok(Some(host_local)));
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(host_local),
            pending_error: None,
        });
    assert_eq!(get_name(&process, socket, false), Ok(Some(host_local)));

    // So may the peer that the socket receives from.
    provider.return_next_datagram_receive(
        &[7],
        Ok(SocketOutcome::Completed(PlatformDatagramReceive {
            received: 1,
            datagram_length: 1,
            source_address: external,
        })),
    );
    assert_eq!(
        receive_data_from(&process, socket, 1, ReceiveFromFlags::NONE),
        Ok(SocketOutcome::Completed(DatagramData {
            data: vec![7],
            datagram_length: 1,
            source_address: external,
        }))
    );
}

#[test]
fn host_addressing_binds_listens_and_accepts_host_addresses() {
    let provider = Arc::new(TestSocketProvider::host());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let readiness = Arc::new(TestReadinessSink::default());
    let accept_next = |listener| {
        accept(
            &process,
            listener,
            FileOpenFlags::NONE,
            Arc::new(TestReadinessSink::default()),
        )
    };

    // The platform must bind the requested IP, a nonzero port, and the
    // requested port if there is one.
    for (retired, (requested_port, kind)) in (1..).zip([
        (0, TestInvalidAddress::Gateway),
        (0, TestInvalidAddress::ZeroPort),
        (40_000, TestInvalidAddress::WrongPort),
    ]) {
        let invalid = create(&process, create_request(), readiness.clone()).unwrap();
        provider.return_invalid_bind_address_once(kind);
        assert_eq!(
            bind(
                &process,
                invalid,
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, requested_port)
            ),
            Err(BrokerError::Internal)
        );
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired
        );
        process.close_object_reference(invalid).unwrap();
    }

    // Multicast addresses and the limited broadcast address are never the
    // host's own.
    let unbindable = create(&process, create_request(), readiness.clone()).unwrap();
    for ip in [Ipv4Addr::new(224, 0, 0, 1), Ipv4Addr::BROADCAST] {
        assert_eq!(
            bind(&process, unbindable, SocketAddrV4::new(ip, 0)),
            Ok(SocketOutcome::Failed(SocketError::AddressNotAvailable))
        );
    }
    assert_eq!(provider.state.binds.lock().unwrap().len(), 3);
    process.close_object_reference(unbindable).unwrap();

    // The guest's ReuseAddress reaches the platform, which binds with it.
    let wildcard_listener = create(&process, create_request(), readiness.clone()).unwrap();
    assert_eq!(
        set_option(
            &process,
            wildcard_listener,
            SocketOptionValue::ReuseAddress(true)
        ),
        Ok(())
    );
    assert_eq!(
        get_option(&process, wildcard_listener, SocketOptionName::ReuseAddress),
        Ok(SocketOptionValue::ReuseAddress(true))
    );
    assert_eq!(
        provider.state.tcp_option_sets.lock().unwrap().as_slice(),
        [SocketOptionValue::ReuseAddress(true)]
    );

    // An unbound listener binds an ephemeral port on every address and
    // accepts a concrete address on that port.
    let wildcard_address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 50_004);
    assert_eq!(
        listen(&process, wildcard_listener, 1),
        Ok(SocketOutcome::Completed(wildcard_address))
    );
    let host_local = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), wildcard_address.port());
    let client = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 40_000);
    provider.accept_next_host_connection(host_local, client);
    let SocketOutcome::Completed(accepted) = accept_next(wildcard_listener).unwrap() else {
        panic!("host accept failed");
    };
    assert_eq!(
        (accepted.local_address, accepted.remote_address),
        (host_local, client)
    );
    process.close_object_reference(accepted.handle).unwrap();

    // A lease that holds the connector's port within the provider keeps its
    // owner alive until the accepted stream closes.
    let port_owner: Arc<dyn core::any::Any + Send + Sync> = Arc::new(());
    let connector = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40_001);
    provider.accept_next_host_lease(
        host_local,
        GuestSourceLease::with_port_owner(connector, Arc::clone(&port_owner)),
    );
    let SocketOutcome::Completed(accepted) = accept_next(wildcard_listener).unwrap() else {
        panic!("host accept failed");
    };
    assert_eq!(accepted.remote_address, connector);
    assert_eq!(Arc::strong_count(&port_owner), 2);
    process.close_object_reference(accepted.handle).unwrap();
    assert_eq!(Arc::strong_count(&port_owner), 1);

    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    for local_address in [
        SocketAddrV4::new(*host_local.ip(), host_local.port() + 1),
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, host_local.port()),
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), host_local.port()),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, host_local.port()),
    ] {
        provider.accept_next_host_connection(local_address, client);
        provider.retain_next_socket();
        assert!(matches!(
            accept_next(wildcard_listener),
            Err(BrokerError::Internal)
        ));
    }
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 4
    );
    provider
        .state
        .retained_platform_sockets
        .lock()
        .unwrap()
        .clear();

    // A listener on one host IP, which need not be a guest address, accepts
    // only connections to that IP.
    let exact_listener = create(&process, create_request(), readiness).unwrap();
    let exact_address = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 11), 50_005);
    assert_eq!(
        bind(
            &process,
            exact_listener,
            SocketAddrV4::new(*exact_address.ip(), 0)
        ),
        Ok(SocketOutcome::Completed(exact_address))
    );
    assert_eq!(
        listen(&process, exact_listener, 1),
        Ok(SocketOutcome::Completed(exact_address))
    );
    provider.accept_next_host_connection(
        SocketAddrV4::new(*host_local.ip(), exact_address.port()),
        client,
    );
    assert!(matches!(
        accept_next(exact_listener),
        Err(BrokerError::Internal)
    ));
    provider.accept_next_host_connection(exact_address, client);
    assert!(matches!(
        accept_next(exact_listener),
        Ok(SocketOutcome::Completed(_))
    ));
}

#[test]
fn abandoned_connect_wakes_waiters() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let readiness = Arc::new(TestReadinessSink::default());
    let socket = create(&process, create_request(), readiness.clone()).unwrap();
    let object = process
        .authorized_object(socket, ObjectRights::WRITE)
        .unwrap();
    readiness.republished.lock().unwrap().clear();

    // A waiter that saw the attempt in progress is woken although the socket
    // returns to its earlier readiness.
    provider.fail_next_connect();
    assert_eq!(
        transport_connect(&process, &object, loopback_address()),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        readiness.republished.lock().unwrap().as_slice(),
        [(socket, ReadinessFlags::WRITE | ReadinessFlags::CLOSED)]
    );
}

#[test]
fn accepted_guest_source_lease_is_retained() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let listener_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let connector_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let listener = create(
        &listener_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let listener_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 44000);
    assert_eq!(
        bind(&listener_session, listener, listener_address),
        Ok(SocketOutcome::Completed(listener_address))
    );
    assert_eq!(
        listen(&listener_session, listener, 1),
        Ok(SocketOutcome::Completed(listener_address))
    );

    let wildcard_source = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 44002);
    let concrete_source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, wildcard_source.port());
    let connector = create(
        &connector_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        bind(&connector_session, connector, wildcard_source),
        Ok(SocketOutcome::Completed(wildcard_source))
    );
    provider.queue_next_guest_connect();
    assert_eq!(
        connect(&connector_session, connector, listener_address),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    connector_session.close_object_reference(connector).unwrap();
    assert!(matches!(
        broker.core.socket_ports.reserve(
            create_request(),
            SocketAddrV4::new(GUEST_IPV4_ADDRESS, wildcard_source.port())
        ),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));

    let SocketOutcome::Completed(accepted) = accept(
        &listener_session,
        listener,
        FileOpenFlags::NONE,
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap() else {
        panic!("guest-local accept failed");
    };
    assert_eq!(accepted.local_address, listener_address);
    assert_eq!(accepted.remote_address, concrete_source);
    listener_session.close_object_reference(listener).unwrap();
    assert!(matches!(
        broker
            .core
            .socket_ports
            .reserve(create_request(), listener_address),
        Ok(SocketOutcome::Completed(_))
    ));
    assert!(matches!(
        broker.core.socket_ports.reserve(
            create_request(),
            SocketAddrV4::new(GUEST_IPV4_ADDRESS, wildcard_source.port())
        ),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    listener_session
        .close_object_reference(accepted.handle)
        .unwrap();
    assert!(matches!(
        broker
            .core
            .socket_ports
            .reserve(create_request(), wildcard_source),
        Ok(SocketOutcome::Completed(_))
    ));
}

#[test]
fn queued_guest_source_lease_is_released_when_listener_retires() {
    check_queued_guest_source_lease_release(false);
}

#[test]
fn queued_guest_source_lease_is_released_when_listener_stops() {
    check_queued_guest_source_lease_release(true);
}

fn check_queued_guest_source_lease_release(stop_listener: bool) {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let listener_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let connector_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let listener_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 44010);
    let listener = create(
        &listener_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        bind(&listener_session, listener, listener_address),
        Ok(SocketOutcome::Completed(listener_address))
    );
    assert_eq!(
        listen(&listener_session, listener, 1),
        Ok(SocketOutcome::Completed(listener_address))
    );

    let wildcard_source = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 44012);
    let connector = create(
        &connector_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        bind(&connector_session, connector, wildcard_source),
        Ok(SocketOutcome::Completed(wildcard_source))
    );
    provider.queue_next_guest_connect();
    assert_eq!(
        connect(&connector_session, connector, listener_address),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    connector_session.close_object_reference(connector).unwrap();
    assert!(matches!(
        broker
            .core
            .socket_ports
            .reserve(create_request(), wildcard_source),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));

    if stop_listener {
        assert_eq!(
            shutdown(&listener_session, listener, ShutdownMode::StopListening),
            Ok(SocketOutcome::Completed(()))
        );
        assert!(matches!(
            accept(
                &listener_session,
                listener,
                FileOpenFlags::NONE,
                Arc::new(TestReadinessSink::default())
            ),
            Ok(SocketOutcome::Failed(SocketError::NotConnected))
        ));
    } else {
        listener_session.close_object_reference(listener).unwrap();
    }
    let source_binding = broker
        .core
        .socket_ports
        .reserve(create_request(), wildcard_source)
        .unwrap();
    assert!(matches!(source_binding, SocketOutcome::Completed(_)));

    if stop_listener {
        listener_session.close_object_reference(listener).unwrap();
        return;
    }

    let replacement = create(
        &listener_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        bind(&listener_session, replacement, listener_address),
        Ok(SocketOutcome::Completed(listener_address))
    );
    assert_eq!(
        listen(&listener_session, replacement, 1),
        Ok(SocketOutcome::Completed(listener_address))
    );
    assert!(matches!(
        accept(
            &listener_session,
            replacement,
            FileOpenFlags::NONE,
            Arc::new(TestReadinessSink::default())
        ),
        Err(BrokerError::WouldBlock)
    ));
    listener_session
        .close_object_reference(replacement)
        .unwrap();
}

/// Returns the socket quota held by the resources charged to `process`.
fn process_reserved_sockets(process: &BrokerProcess) -> usize {
    process
        .socket_account()
        .unwrap()
        .reserved_sockets
        .load(Ordering::Relaxed)
}

fn test_broker(socket_provider: Arc<dyn SocketProvider>) -> TestBroker {
    test_broker_with_policy(socket_provider, &crate::SocketPolicy::guest_network())
}

fn test_broker_with_policy(
    socket_provider: Arc<dyn SocketProvider>,
    socket_policy: &crate::SocketPolicy,
) -> TestBroker {
    let core = BrokerCore {
        policy: crate::PolicyEngine::with_unauthenticated_rights(crate::ObjectRights::all())
            .with_socket_policy(*socket_policy),
        limits: crate::BrokerCoreLimits::new_with_all_limits(16, 4, 8, 8),
        unix_sockets: Arc::new(crate::unix_socket::UnixSockets::new(
            &crate::BrokerCoreLimits::DEFAULT,
        )),
        shared_futexes: Arc::default(),
        segments: crate::segment::SegmentService::new(&crate::BrokerCoreLimits::DEFAULT, None)
            .unwrap(),
        next_process_key: core::sync::atomic::AtomicU64::new(1),
        key_ids: Arc::new(Mutex::new(
            crate::id::IdAllocator::new(crate::id::MAX_ALLOCATED_ID).unwrap(),
        )),
        key_bytes: Arc::default(),
        system_keys: spin::Once::new(),
        next_credential_version: core::sync::atomic::AtomicU64::new(1),
        next_pid_namespace_id: core::sync::atomic::AtomicU64::new(1),
        next_procfs_id: core::sync::atomic::AtomicU64::new(1),
        pid_namespaces: Arc::new(AtomicUsize::new(0)),
        live_processes: AtomicUsize::new(0),
        process_tree_lock: Arc::new(spin::Mutex::new(())),
        active_thread_count: AtomicUsize::new(0),
        next_reference_handle: spin::RwLock::new(1),
        references: spin::RwLock::new(hashbrown::HashMap::new()),
        pending_references: AtomicUsize::new(0),
        reserved_pipe_capacity: Arc::new(AtomicUsize::new(0)),
        reserved_sockets: Arc::new(AtomicUsize::new(0)),
        readiness_queue_entries: Arc::new(AtomicUsize::new(0)),
        reserved_child_image_size: Arc::new(core::sync::atomic::AtomicU64::new(0)),
        random_provider: Arc::new(crate::random::TestRandomProvider),
        socket_addressing: socket_provider.addressing(),
        socket_provider,
        vsock_provider: None,
        timer_provider: Arc::new(crate::timer::UnsupportedTimerProvider),
        socket_ports: BrokerSocketPorts::default(),
        tcp_interception: super::TcpInterception::default(),
    };
    let core = Arc::new(core);
    let pid_namespace = Arc::new(crate::PidNamespace::new(&core).unwrap());
    TestBroker {
        core,
        pid_namespace,
        fs: Arc::new(crate::fs::UnsupportedFileService),
        job: crate::job::Job::new(None),
        host_names: litebox_broker_protocol::process::HostNames::default(),
        launch: crate::test_support::test_launch(),
    }
}

pub(crate) fn check_socket_lifecycle(broker: &TestBroker, provider: &TestSocketProvider) {
    check_failed_create_rolls_back(broker, provider);
    check_socket_operations_and_policy(broker, provider);
    check_in_flight_connect_preserves_local_address(broker, provider);
    check_private_tcp_connect_uses_private_source_for_wildcard_binding(broker, provider);
    check_tcp_option_state_is_per_socket(broker);
    check_udp_socket_operations(broker, provider);
    check_udp_status_validates_local_address(broker, provider);
    check_concurrent_udp_status_does_not_regress_connection(broker, provider);
    check_server_socket_operations(broker, provider);
    check_failed_listener_shutdown_preserves_state(broker, provider);
    check_listener_shutdown_does_not_race_listen(broker, provider);
    check_connect_errors_classify_peer_state(broker, provider);
    check_concurrent_status_preserves_terminal_state(broker, provider);
    check_stream_status_validates_local_address(broker, provider);
    check_terminal_stream_status_preserves_refined_address(broker, provider);
    check_quota_waits_for_deferred_retirement(broker, provider);
    check_platform_socket_retires_before_last_arc_drop(broker, provider);
    check_socket_quotas(broker);
    check_invalid_bind_response_retires_socket(broker, provider);
    check_automatic_bind_retains_reservation_during_retirement(broker, provider);
    check_duplicate_port_binding_retires_socket(broker, provider);
    check_pending_errors_and_readiness(broker, provider);
    check_error_queries_wait_for_one_in_flight(broker, provider);
}

fn check_platform_socket_retires_before_last_arc_drop(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    let dropped_before = provider.state.dropped_sockets.load(Ordering::Relaxed);

    provider.retain_next_socket();
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    process.close_object_reference(handle).unwrap();

    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    assert_eq!(
        provider.state.dropped_sockets.load(Ordering::Relaxed),
        dropped_before
    );

    provider
        .state
        .retained_platform_sockets
        .lock()
        .unwrap()
        .clear();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    assert_eq!(
        provider.state.dropped_sockets.load(Ordering::Relaxed),
        dropped_before + 1
    );
}

fn check_failed_create_rolls_back(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    provider.fail_next_create();
    let readiness = Arc::new(TestReadinessSink::default());
    assert_eq!(
        create(&process, create_request(), readiness.clone()),
        Err(BrokerError::OutOfMemory)
    );
    provider
        .state
        .failed_readiness
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .publish(ReadinessFlags::READ);
    assert!(readiness.published.lock().unwrap().is_empty());
    assert_eq!(readiness.retired.lock().unwrap().len(), 1);
    assert_eq!(broker.core.pending_references.load(Ordering::Relaxed), 0);
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 0);
    assert_eq!(process_reserved_sockets(&process), 0);
}

#[test]
fn failed_accept_rolls_back_readiness_and_quota() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let listener = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let local_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41999);
    assert_eq!(
        bind(&process, listener, local_address),
        Ok(SocketOutcome::Completed(local_address))
    );
    assert_eq!(
        listen(&process, listener, 1),
        Ok(SocketOutcome::Completed(local_address))
    );
    let reserved_sockets = broker.core.reserved_sockets.load(Ordering::Relaxed);
    let session_sockets = process_reserved_sockets(&process);

    for failure in [TestAcceptFailure::Socket, TestAcceptFailure::Broker] {
        let readiness = Arc::new(TestReadinessSink::default());
        provider.fail_next_accept(failure);
        let result = accept(&process, listener, FileOpenFlags::NONE, readiness.clone());
        match failure {
            TestAcceptFailure::Socket => assert!(matches!(
                result,
                Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
            )),
            TestAcceptFailure::Broker => {
                assert!(matches!(result, Err(BrokerError::OutOfMemory)));
            }
        }
        let registration = provider
            .state
            .failed_accept_readiness
            .lock()
            .unwrap()
            .take()
            .expect("failed accept did not retain readiness");
        registration.publish(ReadinessFlags::READ);
        assert!(readiness.published.lock().unwrap().is_empty());
        assert_eq!(readiness.retired.lock().unwrap().len(), 1);
        assert_eq!(broker.core.pending_references.load(Ordering::Relaxed), 0);
        assert_eq!(
            broker.core.reserved_sockets.load(Ordering::Relaxed),
            reserved_sockets
        );
        assert_eq!(process_reserved_sockets(&process), session_sockets);
    }

    process.close_object_reference(listener).unwrap();
}

/// A sink whose every publication fails.
struct FailingReadinessSink;

impl ReadinessSink for FailingReadinessSink {
    fn max_tracked_objects(&self) -> usize {
        usize::MAX
    }

    fn publish(&self, _handle: ObjectHandle, _readiness: ReadinessFlags) -> Result<()> {
        Err(BrokerError::ResourceExhausted)
    }

    fn republish(&self, _handle: ObjectHandle, _readiness: ReadinessFlags) -> Result<()> {
        Err(BrokerError::ResourceExhausted)
    }

    fn retire(&self, _handle: ObjectHandle) {}
}

#[test]
fn duplicated_socket_shares_readiness_and_stays_charged_to_its_creator() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let creator = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let target = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let failing = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let creator_id = creator.id();
    let creator_key = creator.key();
    let creator_sink = Arc::new(TestReadinessSink::default());
    let socket = create(&creator, create_udp_request(), creator_sink.clone()).unwrap();
    let duplicate = creator
        .duplicate_object_reference_to(socket, &target, ObjectRights::all())
        .unwrap();
    let target_sink = Arc::new(TestReadinessSink::default());
    target
        .register_readiness(&(target_sink.clone() as Arc<dyn ReadinessSink>))
        .unwrap();
    creator
        .duplicate_object_reference_to(socket, &failing, ObjectRights::all())
        .unwrap();
    failing
        .register_readiness(&(Arc::new(FailingReadinessSink) as Arc<dyn ReadinessSink>))
        .unwrap();
    creator_sink.published.lock().unwrap().clear();
    let provider_readiness = provider
        .state
        .live_readiness
        .lock()
        .unwrap()
        .clone()
        .unwrap();

    // A publication reaches every reference, whatever another reference's
    // sink does with it.
    provider_readiness.publish(ReadinessFlags::READ);
    assert_eq!(
        *creator_sink.published.lock().unwrap(),
        [(socket, ReadinessFlags::READ)]
    );
    assert_eq!(
        *target_sink.published.lock().unwrap(),
        [(duplicate, ReadinessFlags::READ)]
    );
    provider_readiness.republish(ReadinessFlags::READ);
    assert_eq!(
        *creator_sink.republished.lock().unwrap(),
        [(socket, ReadinessFlags::READ)]
    );
    assert_eq!(
        *target_sink.republished.lock().unwrap(),
        [(duplicate, ReadinessFlags::READ)]
    );
    drop(failing);

    // The duplicate keeps the socket, and the creator's provider state, after
    // the creator releases its references and its ID, which a later process
    // may reuse, since the state is keyed by the creator's key.
    let retired_sockets = provider.state.retired_sockets.load(Ordering::Relaxed);
    creator.cleanup(true);
    assert_eq!(*creator_sink.retired.lock().unwrap(), [socket]);
    assert!(
        !provider
            .state
            .closed_processes
            .lock()
            .unwrap()
            .contains(&creator_key)
    );
    assert!(
        !broker
            .pid_namespace
            .id_allocator
            .lock()
            .is_allocated(creator_id.0)
    );
    provider_readiness.publish(ReadinessFlags::WRITE);
    assert_eq!(creator_sink.published.lock().unwrap().len(), 1);
    assert_eq!(
        target_sink.published.lock().unwrap().last(),
        Some(&(duplicate, ReadinessFlags::WRITE))
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_sockets
    );

    target.close_object_reference(duplicate).unwrap();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_sockets + 1
    );
    assert!(
        provider
            .state
            .closed_processes
            .lock()
            .unwrap()
            .contains(&creator_key)
    );
}

#[test]
fn process_reusing_an_id_does_not_share_provider_state() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    // A small ID space makes the creator's ID come round again quickly.
    *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(8).unwrap();
    let creator = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let holder = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let creator_id = creator.id();
    let creator_key = creator.key();
    let socket = create(
        &creator,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let duplicate = creator
        .duplicate_object_reference_to(socket, &holder, ObjectRights::all())
        .unwrap();
    creator.cleanup(true);
    drop(creator);

    let reuser = (0..8)
        .map(|_| {
            broker
                .create_process(CallerCredential::Unauthenticated)
                .unwrap()
        })
        .find(|process| {
            let reused = process.id() == creator_id;
            if !reused {
                process.cleanup(true);
            }
            reused
        })
        .expect("the creator's ID is reused");
    assert_ne!(reuser.key(), creator_key);
    create(
        &reuser,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        provider
            .state
            .creates
            .lock()
            .unwrap()
            .last()
            .map(|(a, _)| *a),
        Some(reuser.key())
    );

    // Each process's provider state closes with its own sockets.
    let closed = |key| {
        provider
            .state
            .closed_processes
            .lock()
            .unwrap()
            .contains(&key)
    };
    reuser.cleanup(true);
    assert!(closed(reuser.key()));
    assert!(!closed(creator_key));
    holder.close_object_reference(duplicate).unwrap();
    assert!(closed(creator_key));
}

#[test]
fn socket_accepted_through_a_duplicate_is_charged_to_the_listener() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let owner = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let sharer = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let connector_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let listener = create(
        &owner,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let listener_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 44010);
    assert_eq!(
        bind(&owner, listener, listener_address),
        Ok(SocketOutcome::Completed(listener_address))
    );
    assert_eq!(
        listen(&owner, listener, 1),
        Ok(SocketOutcome::Completed(listener_address))
    );
    let duplicate = owner
        .duplicate_object_reference_to(listener, &sharer, ObjectRights::all())
        .unwrap();
    let connector = create(
        &connector_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    provider.queue_next_guest_connect();
    assert_eq!(
        connect(&connector_session, connector, listener_address),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    let SocketOutcome::Completed(accepted) = accept(
        &sharer,
        duplicate,
        FileOpenFlags::NONE,
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap() else {
        panic!("accept through the duplicate failed");
    };
    assert_eq!(process_reserved_sockets(&owner), 2);
    assert_eq!(process_reserved_sockets(&sharer), 0);
    let closed = |process: &BrokerProcess| {
        provider
            .state
            .closed_processes
            .lock()
            .unwrap()
            .contains(&process.key())
    };

    owner.cleanup(true);
    sharer.close_object_reference(duplicate).unwrap();
    assert!(!closed(&owner));
    sharer.close_object_reference(accepted.handle).unwrap();
    assert!(closed(&owner));
    assert!(!closed(&sharer));
    sharer.cleanup(true);
    assert!(closed(&sharer));
    connector_session.close_object_reference(connector).unwrap();
}

#[test]
fn socket_readiness_reaches_readiness_queues() {
    use litebox_broker_protocol::readiness_queue::{
        ReadinessQueueEntryFlags, ReadinessQueueInterest, ReadyEvent,
    };

    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let socket_sink = Arc::new(TestReadinessSink::default());
    let socket = create(&process, create_udp_request(), socket_sink.clone()).unwrap();
    socket_sink.published.lock().unwrap().clear();
    let queue_sink = Arc::new(TestReadinessSink::default());
    let queue =
        crate::readiness_queue::create(&process, &(queue_sink.clone() as Arc<dyn ReadinessSink>))
            .unwrap();
    let interest = ReadinessQueueInterest {
        readiness: ReadinessFlags::READ,
        flags: ReadinessQueueEntryFlags::EDGE_TRIGGERED,
        token: 9,
    };
    let event = ReadyEvent {
        token: 9,
        readiness: ReadinessFlags::READ,
    };
    crate::readiness_queue::add(&process, queue, socket, 0, interest)
        .unwrap()
        .unwrap();
    assert_eq!(
        crate::readiness_queue::take_ready(&process, queue, 4),
        Ok(vec![event])
    );
    assert_eq!(
        crate::readiness_queue::take_ready(&process, queue, 4),
        Ok(vec![])
    );

    // The provider's publication reaches both the socket's reference and the
    // queue.
    queue_sink.republished.lock().unwrap().clear();
    provider
        .state
        .live_readiness
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .publish(ReadinessFlags::READ);
    assert_eq!(
        *socket_sink.published.lock().unwrap(),
        [(socket, ReadinessFlags::READ)]
    );
    assert_eq!(
        *queue_sink.republished.lock().unwrap(),
        [(queue, ReadinessFlags::READ)]
    );
    assert_eq!(
        crate::readiness_queue::take_ready(&process, queue, 4),
        Ok(vec![event])
    );

    process.close_object_reference(queue).unwrap();
    process.close_object_reference(socket).unwrap();
}

#[test]
fn takes_wake_callers_that_found_the_queue_empty_meanwhile() {
    use litebox_broker_protocol::readiness_queue::{
        ReadinessQueueEntryFlags, ReadinessQueueInterest, ReadyEvent,
    };

    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let socket = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let queue_sink = Arc::new(TestReadinessSink::default());
    let queue =
        crate::readiness_queue::create(&process, &(queue_sink.clone() as Arc<dyn ReadinessSink>))
            .unwrap();
    let interest = ReadinessQueueInterest {
        readiness: ReadinessFlags::READ,
        flags: ReadinessQueueEntryFlags::empty(),
        token: 9,
    };
    let event = ReadyEvent {
        token: 9,
        readiness: ReadinessFlags::READ,
    };
    crate::readiness_queue::add(&process, queue, socket, 0, interest)
        .unwrap()
        .unwrap();
    queue_sink.republished.lock().unwrap().clear();

    // Another caller finds the queue empty while a take holds its entry, so
    // the take wakes it after queueing the level-triggered entry again.
    let observer = Arc::clone(&process);
    *provider.state.readiness_hook.lock().unwrap() = Some(std::boxed::Box::new(move || {
        assert_eq!(
            observer.check_readiness(queue),
            Ok(ReadinessFlags::default())
        );
    }));
    assert_eq!(
        crate::readiness_queue::take_ready(&process, queue, 4),
        Ok(vec![event])
    );
    provider.state.readiness_hook.lock().unwrap().take();
    assert_eq!(
        *queue_sink.republished.lock().unwrap(),
        [(queue, ReadinessFlags::READ)]
    );

    // Otherwise, queueing the entry again wakes no one.
    queue_sink.republished.lock().unwrap().clear();
    assert_eq!(
        crate::readiness_queue::take_ready(&process, queue, 4),
        Ok(vec![event])
    );
    assert_eq!(*queue_sink.republished.lock().unwrap(), []);

    process.close_object_reference(queue).unwrap();
    process.close_object_reference(socket).unwrap();
}

#[test]
fn invalid_accepted_metadata_retires_socket_readiness_and_quota() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(Arc::clone(&provider) as Arc<dyn SocketProvider>);
    for (requested_listener, invalid_address) in [
        (
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41997),
            TestInvalidAddress::WrongPort,
        ),
        (
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            TestInvalidAddress::Gateway,
        ),
        (
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 41996),
            TestInvalidAddress::LoopbackAlias,
        ),
    ] {
        let listener_session = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let connector_session = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let listener = create(
            &listener_session,
            create_request(),
            Arc::new(TestReadinessSink::default()),
        )
        .unwrap();
        let SocketOutcome::Completed(local_address) =
            bind(&listener_session, listener, requested_listener).unwrap()
        else {
            panic!("listener bind failed");
        };
        assert_eq!(
            listen(&listener_session, listener, 1),
            Ok(SocketOutcome::Completed(local_address))
        );
        let destination = if local_address.ip().is_unspecified() {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_address.port())
        } else {
            local_address
        };
        let connector = create(
            &connector_session,
            create_request(),
            Arc::new(TestReadinessSink::default()),
        )
        .unwrap();
        provider.queue_next_guest_connect();
        assert_eq!(
            connect(&connector_session, connector, destination),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
        );
        connector_session.close_object_reference(connector).unwrap();

        let readiness = Arc::new(TestReadinessSink::default());
        provider.return_invalid_accept_address_once(invalid_address);
        provider.retain_next_socket();
        let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
        assert!(matches!(
            accept(
                &listener_session,
                listener,
                FileOpenFlags::NONE,
                readiness.clone()
            ),
            Err(BrokerError::Internal)
        ));
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired_before + 1
        );
        let registration = provider
            .state
            .retained_platform_sockets
            .lock()
            .unwrap()
            .last()
            .expect("rejected accepted socket was not retained")
            .readiness
            .clone();
        registration.publish(ReadinessFlags::READ);
        assert!(readiness.published.lock().unwrap().is_empty());
        assert_eq!(readiness.retired.lock().unwrap().len(), 1);
        assert_eq!(broker.core.pending_references.load(Ordering::Relaxed), 0);
        assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 1);
        assert_eq!(process_reserved_sockets(&listener_session), 1);
        assert_eq!(process_reserved_sockets(&connector_session), 0);
        provider
            .state
            .retained_platform_sockets
            .lock()
            .unwrap()
            .clear();
        listener_session.close_object_reference(listener).unwrap();
    }
}

fn check_in_flight_connect_preserves_local_address(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = Arc::new(
        broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
    );
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let local_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41998);
    assert_eq!(
        bind(&process, handle, local_address),
        Ok(SocketOutcome::Completed(local_address))
    );
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let connect_calls = provider.state.connect_calls.load(Ordering::Relaxed);
    *provider.state.connect_block.lock().unwrap() = Some((started_tx, release_rx));

    let connect_session = Arc::clone(&process);
    let connecting =
        std::thread::spawn(move || connect(&connect_session, handle, loopback_address()));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Connecting,
            local_address: Some(local_address),
            pending_error: None,
        })
    );
    // Every other operation also sees the attempt, without using the transport before it starts
    // connecting.
    for address in [
        loopback_address(),
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
    ] {
        assert_eq!(
            connect(&process, handle, address),
            Ok(SocketOutcome::Failed(SocketError::AlreadyInProgress))
        );
    }
    assert_eq!(
        send(&process, handle, &[1], SendFlags::NONE),
        Err(BrokerError::WouldBlock)
    );
    assert_eq!(
        receive_data(&process, handle, 1, ReceiveFlags::NONE, 0, 0),
        Err(BrokerError::WouldBlock)
    );
    assert_eq!(
        receive_data(&process, handle, 0, ReceiveFlags::NONE, 0, 0),
        Ok(SocketOutcome::Completed(StreamData::Received(Vec::new())))
    );
    // A connect that checked the state before this attempt started sees it when claiming the
    // socket.
    let object = process
        .authorized_object(handle, ObjectRights::WRITE)
        .unwrap();
    assert_eq!(
        transport_connect(&process, &object, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::AlreadyInProgress))
    );
    assert_eq!(
        provider.state.connect_calls.load(Ordering::Relaxed),
        connect_calls + 1
    );
    release_tx.send(()).unwrap();
    assert_eq!(
        connecting.join().unwrap(),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    assert_eq!(
        transport_connect(&process, &object, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::AlreadyInProgress))
    );
    provider.return_next_status(SocketConnectionStatus::Connected, None);
    assert_eq!(
        check_connect(&process, handle),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(
        transport_connect(&process, &object, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::AlreadyConnected))
    );
    assert_eq!(
        provider.state.connect_calls.load(Ordering::Relaxed),
        connect_calls + 1
    );
    drop(object);
    process.close_object_reference(handle).unwrap();
}

fn check_invalid_bind_response_retires_socket(broker: &TestBroker, provider: &TestSocketProvider) {
    let first_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let second_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let readiness = Arc::new(TestReadinessSink::default());
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42000);

    let invalid = create(&first_session, create_request(), readiness.clone()).unwrap();
    provider.return_invalid_bind_address_once(TestInvalidAddress::WrongPort);
    assert_eq!(
        bind(&first_session, invalid, address),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    assert_eq!(
        status(&first_session, invalid),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: None,
            pending_error: None,
        })
    );
    assert_eq!(
        bind(&first_session, invalid, address),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );

    let replacement = create(&second_session, create_request(), readiness.clone()).unwrap();
    assert_eq!(
        bind(&second_session, replacement, address),
        Ok(SocketOutcome::Completed(address))
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    first_session.close_object_reference(invalid).unwrap();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    second_session.close_object_reference(replacement).unwrap();

    let invalid_ip = create(
        &first_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let retired_before_invalid_ip = provider.state.retired_sockets.load(Ordering::Relaxed);
    provider.return_invalid_bind_address_once(TestInvalidAddress::Gateway);
    assert_eq!(
        bind(
            &first_session,
            invalid_ip,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42004),
        ),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_invalid_ip + 1
    );
    first_session.close_object_reference(invalid_ip).unwrap();

    let blocking_session = Arc::new(
        broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
    );
    let invalid = create(
        &blocking_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42003);
    provider.return_invalid_bind_address_once(TestInvalidAddress::WrongPort);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.retire_block.lock().unwrap() = Some((started_tx, release_rx));
    let bind_session = Arc::clone(&blocking_session);
    let binding = std::thread::spawn(move || bind(&bind_session, invalid, address));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let reservation_while_retiring = broker.core.socket_ports.reserve(create_request(), address);
    release_tx.send(()).unwrap();
    assert_eq!(binding.join().unwrap(), Err(BrokerError::Internal));
    assert!(matches!(
        reservation_while_retiring,
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    ));
    blocking_session.close_object_reference(invalid).unwrap();

    let invalid_connect = create(&first_session, create_request(), readiness).unwrap();
    let retired_before_connect = provider.state.retired_sockets.load(Ordering::Relaxed);
    provider.return_invalid_bind_address_once(TestInvalidAddress::WrongPort);
    assert_eq!(
        connect(&first_session, invalid_connect, loopback_address()),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_connect + 1
    );
    assert_eq!(
        status(&first_session, invalid_connect),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: None,
            pending_error: None,
        })
    );
    assert_eq!(
        connect(&first_session, invalid_connect, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::ConnectionAborted))
    );
    first_session
        .close_object_reference(invalid_connect)
        .unwrap();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_connect + 1
    );
}

fn check_automatic_bind_retains_reservation_during_retirement(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    for operation in [
        TestAutomaticBindOperation::TcpConnect,
        TestAutomaticBindOperation::TcpListen,
        TestAutomaticBindOperation::UdpSend,
        TestAutomaticBindOperation::UdpConnect,
    ] {
        let request = match operation {
            TestAutomaticBindOperation::TcpConnect | TestAutomaticBindOperation::TcpListen => {
                create_request()
            }
            TestAutomaticBindOperation::UdpSend | TestAutomaticBindOperation::UdpConnect => {
                create_udp_request()
            }
        };
        let process = Arc::new(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .unwrap(),
        );
        let handle = create(&process, request, Arc::new(TestReadinessSink::default())).unwrap();
        provider.return_invalid_bind_address_once(TestInvalidAddress::WrongPort);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *provider.state.retire_block.lock().unwrap() = Some((started_tx, release_rx));
        let operation_session = Arc::clone(&process);
        let in_flight = std::thread::spawn(move || match operation {
            TestAutomaticBindOperation::TcpConnect => {
                connect(&operation_session, handle, loopback_address()).map(|_| ())
            }
            TestAutomaticBindOperation::TcpListen => {
                listen(&operation_session, handle, 1).map(|_| ())
            }
            TestAutomaticBindOperation::UdpSend => send_to(
                &operation_session,
                handle,
                b"x",
                SendFlags::NONE,
                Some(loopback_address()),
            )
            .map(|_| ()),
            TestAutomaticBindOperation::UdpConnect => {
                connect(&operation_session, handle, loopback_address()).map(|_| ())
            }
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let local_address = *provider
            .state
            .binds
            .lock()
            .unwrap()
            .last()
            .expect("automatic bind was not recorded");
        let reservation_while_retiring = broker.core.socket_ports.reserve(request, local_address);
        release_tx.send(()).unwrap();
        assert_eq!(in_flight.join().unwrap(), Err(BrokerError::Internal));
        assert!(matches!(
            reservation_while_retiring,
            Ok(SocketOutcome::Failed(SocketError::AddressInUse))
        ));
        process.close_object_reference(handle).unwrap();
    }
}

fn check_duplicate_port_binding_retires_socket(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let original_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42001);
    assert_eq!(
        bind(&process, handle, original_address),
        Ok(SocketOutcome::Completed(original_address))
    );

    let duplicate_ports = BrokerSocketPorts::default();
    let duplicate_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42002);
    let SocketOutcome::Completed((duplicate_address, duplicate_binding)) = duplicate_ports
        .reserve(create_request(), duplicate_address)
        .unwrap()
    else {
        panic!("duplicate-binding test could not reserve a port");
    };
    let object = process
        .authorized_object(handle, ObjectRights::WRITE)
        .unwrap();
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(
        attach_binding(&object, duplicate_address, Some(duplicate_binding)),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(original_address),
            pending_error: None,
        })
    );
    assert!(matches!(
        broker
            .core
            .socket_ports
            .reserve(create_request(), original_address),
        Ok(SocketOutcome::Completed(_))
    ));
    assert!(matches!(
        duplicate_ports.reserve(create_request(), duplicate_address),
        Ok(SocketOutcome::Completed(_))
    ));

    process.close_object_reference(handle).unwrap();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
}

fn check_socket_operations_and_policy(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let other = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let readiness = Arc::new(TestReadinessSink::default());
    let handle = create(&process, create_request(), readiness.clone()).unwrap();
    assert_eq!(
        provider.state.creates.lock().unwrap().last(),
        Some(&(process.key(), create_request()))
    );
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 1);
    assert_eq!(process_reserved_sockets(&process), 1);
    assert_eq!(status(&other, handle), Err(BrokerError::UnknownObject));
    assert_eq!(
        connect(
            &process,
            handle,
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80),
        ),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: None,
            pending_error: None,
        })
    );
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    let local_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic TCP bind was not recorded");
    assert_eq!(
        provider
            .state
            .connect_source_addresses
            .lock()
            .unwrap()
            .last(),
        Some(&Some(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            local_address.port(),
        )))
    );
    // Creation publishes an unconnected stream's `WRITE | CLOSED`. The
    // provider's publication during the connect still sees the unconnected
    // view, and the connect's final synchronization reveals the transport's
    // `WRITE`.
    let unconnected = ReadinessFlags::WRITE | ReadinessFlags::CLOSED;
    assert_eq!(
        readiness.published.lock().unwrap().as_slice(),
        [
            (handle, unconnected),
            (handle, unconnected),
            (handle, ReadinessFlags::WRITE)
        ]
    );
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(local_address),
            pending_error: None,
        })
    );
    assert_eq!(
        process.check_readiness(handle),
        Ok(ReadinessFlags::READ | ReadinessFlags::WRITE)
    );
    assert_eq!(
        send(&process, handle, &[1, 2, 3], SendFlags::NONE),
        Ok(SocketOutcome::Completed(3))
    );
    provider.return_next_send_count(4);
    assert_eq!(
        send(&process, handle, &[1, 2, 3], SendFlags::NONE),
        Err(BrokerError::Internal)
    );
    provider.return_next_send_count(0);
    assert_eq!(
        send(&process, handle, &[1, 2, 3], SendFlags::NONE),
        Err(BrokerError::Internal)
    );
    provider.return_next_send_count(2);
    assert_eq!(
        send(&process, handle, &[1, 2, 3], SendFlags::NONE),
        Ok(SocketOutcome::Completed(2))
    );
    assert_eq!(
        send(&process, handle, &[], SendFlags::NONE),
        Ok(SocketOutcome::Completed(0))
    );
    // A faulting buffer fails the transfer.
    assert_eq!(
        send(
            &process,
            handle,
            &FaultingBuffer::new(1, 0),
            SendFlags::NONE
        ),
        Err(Fault.into())
    );
    assert_eq!(
        receive(
            &process,
            handle,
            &mut FaultingBuffer::new(1, 0),
            ReceiveFlags::NONE,
            0,
            0,
        ),
        Err(Fault.into())
    );
    let sent_before = provider.state.sent.lock().unwrap().len();
    assert_eq!(
        send(
            &process,
            handle,
            &vec![0; MAX_SOCKET_TRANSFER_SIZE as usize + 1],
            SendFlags::NONE,
        ),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(provider.state.sent.lock().unwrap().len(), sent_before);
    let receive_calls = provider.state.receive_calls.load(Ordering::Relaxed);
    assert_eq!(
        receive_data(&process, handle, 1, ReceiveFlags::WAITALL, 0, 0),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        provider.state.receive_calls.load(Ordering::Relaxed),
        receive_calls
    );
    assert_eq!(
        receive_data(&process, handle, 4, ReceiveFlags::PEEK, 0, 4),
        Ok(SocketOutcome::Completed(StreamData::Received(vec![7, 9],)))
    );
    // The platform must receive some bytes, but no more than requested.
    for (copied, received) in [(&[][..], 0), (&[7], 2)] {
        provider.return_next_stream_receive(
            copied,
            Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(
                received,
            ))),
        );
        assert_eq!(
            receive_data(&process, handle, 1, ReceiveFlags::NONE, 0, 0),
            Err(BrokerError::Internal)
        );
    }
    assert_eq!(
        receive_data(&process, handle, 1, ReceiveFlags::PEEK, 1, 2),
        Err(BrokerError::UnsupportedOperation)
    );
    let receive_calls = provider.state.receive_calls.load(Ordering::Relaxed);
    assert_eq!(
        receive_data(
            &process,
            handle,
            MAX_SOCKET_TRANSFER_SIZE as usize + 1,
            ReceiveFlags::NONE,
            0,
            0,
        ),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        provider.state.receive_calls.load(Ordering::Relaxed),
        receive_calls
    );
    assert_eq!(
        set_option(&process, handle, SocketOptionValue::NoDelay(true)),
        Ok(())
    );
    assert_eq!(
        get_option(&process, handle, SocketOptionName::NoDelay),
        Ok(SocketOptionValue::NoDelay(true))
    );
    assert_eq!(
        set_option(&process, handle, SocketOptionValue::KeepAlive(true)),
        Ok(())
    );
    assert_eq!(
        get_option(&process, handle, SocketOptionName::KeepAlive),
        Ok(SocketOptionValue::KeepAlive(true))
    );
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::Both),
        Ok(SocketOutcome::Completed(()))
    );
    assert_eq!(
        send(&process, handle, &[], SendFlags(1)),
        Err(BrokerError::UnsupportedOperation)
    );
    let in_flight = socket_resource(&process, handle, ObjectRights::WAIT).unwrap();
    assert_eq!(process.close_object_reference(handle), Ok(()));
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 1);
    // The reference's registration retires with it, while the in-flight
    // operation keeps the socket.
    assert_eq!(readiness.retired.lock().unwrap().as_slice(), [handle]);
    assert_eq!(provider.state.dropped_sockets.load(Ordering::Relaxed), 0);
    drop(in_flight);
    assert_eq!(provider.state.dropped_sockets.load(Ordering::Relaxed), 1);
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 0);
    assert_eq!(process_reserved_sockets(&process), 0);
    assert_eq!(
        provider.state.sent.lock().unwrap().as_slice(),
        [1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3]
    );
    assert_eq!(provider.state.connect_calls.load(Ordering::Relaxed), 1);
    assert_eq!(provider.state.status_calls.load(Ordering::Relaxed), 1);
    assert_eq!(provider.state.shutdown_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        provider.state.tcp_option_sets.lock().unwrap().as_slice(),
        [
            SocketOptionValue::NoDelay(true),
            SocketOptionValue::KeepAlive(true),
        ]
    );
    let process_key = process.key();
    drop(other);
    drop(process);
    assert!(
        provider
            .state
            .closed_processes
            .lock()
            .unwrap()
            .contains(&process_key)
    );
}

fn check_tcp_option_state_is_per_socket(broker: &TestBroker) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let first = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();

    assert_eq!(
        set_option(&process, first, SocketOptionValue::NoDelay(true)),
        Ok(())
    );
    assert_eq!(
        set_option(&process, first, SocketOptionValue::KeepAlive(true)),
        Ok(())
    );
    assert_eq!(process.close_object_reference(first), Ok(()));

    let second = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        get_option(&process, second, SocketOptionName::NoDelay),
        Ok(SocketOptionValue::NoDelay(false))
    );
    assert_eq!(
        get_option(&process, second, SocketOptionName::KeepAlive),
        Ok(SocketOptionValue::KeepAlive(false))
    );

    assert_eq!(process.close_object_reference(second), Ok(()));
}

#[test]
fn sockets_store_options_and_status_flags() {
    let broker = test_broker(Arc::new(TestSocketProvider::default()));
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    for request in [create_request(), create_udp_request()] {
        let handle = create(&process, request, Arc::new(TestReadinessSink::default())).unwrap();
        assert_eq!(
            get_option(&process, handle, SocketOptionName::ReceiveTimeout),
            Ok(SocketOptionValue::ReceiveTimeout(None))
        );
        for value in [
            SocketOptionValue::ReceiveTimeout(Some(Duration::from_millis(1500))),
            SocketOptionValue::SendTimeout(Some(Duration::from_secs(2))),
            SocketOptionValue::Linger(Some(Duration::from_secs(3))),
            SocketOptionValue::ReuseAddress(true),
            SocketOptionValue::KeepAlive(true),
            SocketOptionValue::Broadcast(true),
        ] {
            assert_eq!(set_option(&process, handle, value), Ok(()));
            assert_eq!(get_option(&process, handle, value.name()), Ok(value));
        }
        if request.protocol == IpProtocol::Udp {
            assert_eq!(
                set_option(&process, handle, SocketOptionValue::NoDelay(true)),
                Err(BrokerError::UnsupportedOperation)
            );
        }
        assert_eq!(
            process.get_status_flags(handle),
            Ok(FileStatusFlags {
                access: FileAccessMode::ReadWrite,
                flags: FileOpenFlags::NONE,
            })
        );
        assert_eq!(
            process.set_status_flags(
                handle,
                FileOpenFlags::STATUS,
                FileOpenFlags::NONBLOCKING | FileOpenFlags::APPEND
            ),
            Ok(())
        );
        assert_eq!(
            process.get_status_flags(handle),
            Ok(FileStatusFlags {
                access: FileAccessMode::ReadWrite,
                flags: FileOpenFlags::NONBLOCKING | FileOpenFlags::APPEND,
            })
        );
        assert_eq!(process.close_object_reference(handle), Ok(()));
    }
    assert_eq!(
        create(
            &process,
            CreateSocketRequest {
                flags: FileOpenFlags::CREATE,
                ..create_request()
            },
            Arc::new(TestReadinessSink::default()),
        ),
        Err(BrokerError::UnsupportedOperation)
    );

    // A non-blocking listener reports that no connection is pending as
    // `NonBlockingWouldBlock`.
    let listener = create(
        &process,
        CreateSocketRequest {
            flags: FileOpenFlags::NONBLOCKING,
            ..create_request()
        },
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        process.get_status_flags(listener),
        Ok(FileStatusFlags {
            access: FileAccessMode::ReadWrite,
            flags: FileOpenFlags::NONBLOCKING,
        })
    );
    let SocketOutcome::Completed(listener_address) = bind(
        &process,
        listener,
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
    )
    .unwrap() else {
        panic!("guest TCP bind failed");
    };
    assert_eq!(
        listen(&process, listener, 1),
        Ok(SocketOutcome::Completed(listener_address))
    );
    assert!(matches!(
        accept(
            &process,
            listener,
            FileOpenFlags::NONE,
            Arc::new(TestReadinessSink::default())
        ),
        Err(BrokerError::NonBlockingWouldBlock)
    ));
    assert_eq!(process.close_object_reference(listener), Ok(()));
}

fn check_private_tcp_connect_uses_private_source_for_wildcard_binding(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert!(matches!(
        connect(&process, handle, SocketAddrV4::new(GUEST_IPV4_ADDRESS, 80),),
        Ok(SocketOutcome::Completed(
            SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
        ))
    ));
    let bound_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic private TCP bind was not recorded");
    assert!(bound_address.ip().is_unspecified());
    assert_ne!(bound_address.port(), 0);
    assert_eq!(
        provider
            .state
            .connect_source_addresses
            .lock()
            .unwrap()
            .last(),
        Some(&Some(SocketAddrV4::new(
            GUEST_IPV4_ADDRESS,
            bound_address.port(),
        )))
    );
    process.close_object_reference(handle).unwrap();
}

fn check_udp_socket_operations(broker: &TestBroker, provider: &TestSocketProvider) {
    let connect_calls_before = provider.state.connect_calls.load(Ordering::Relaxed);
    let connect_sources_before = provider
        .state
        .connect_source_addresses
        .lock()
        .unwrap()
        .len();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let readiness = Arc::new(TestReadinessSink::default());
    let request = CreateSocketRequest {
        address_family: AddressFamily::Ipv4,
        socket_type: SocketType::Datagram,
        protocol: IpProtocol::Udp,
        flags: FileOpenFlags::NONE,
    };
    let handle = create(&process, request, readiness).unwrap();

    assert_eq!(
        set_option(&process, handle, SocketOptionValue::NoDelay(true)),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        get_option(&process, handle, SocketOptionName::NoDelay),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        send_to(&process, handle, b"x", SendFlags::NONE, None),
        Ok(SocketOutcome::Failed(
            SocketError::DestinationAddressRequired
        ))
    );
    assert_eq!(
        send_to(
            &process,
            handle,
            b"x",
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 53)),
        ),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    assert_eq!(
        send_to(
            &process,
            handle,
            b"udp",
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
        ),
        Ok(SocketOutcome::Completed(3))
    );
    provider.return_next_send_count(2);
    assert_eq!(
        send_to(
            &process,
            handle,
            b"udp",
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
        ),
        Err(BrokerError::Internal)
    );
    provider.return_next_send_count(4);
    assert_eq!(
        send_to(
            &process,
            handle,
            b"udp",
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
        ),
        Err(BrokerError::Internal)
    );
    // A faulting buffer fails the transfer.
    assert_eq!(
        send_to(
            &process,
            handle,
            &FaultingBuffer::new(1, 0),
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
        ),
        Err(Fault.into())
    );
    assert_eq!(
        receive_from(
            &process,
            handle,
            &mut FaultingBuffer::new(2, 0),
            ReceiveFromFlags::NONE,
        ),
        Err(Fault.into())
    );
    let send_calls = provider.state.send_calls.load(Ordering::Relaxed);
    assert_eq!(
        send_to(
            &process,
            handle,
            &vec![0; MAX_UDP_DATAGRAM_SIZE as usize + 1],
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
        ),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        provider.state.send_calls.load(Ordering::Relaxed),
        send_calls
    );
    assert_eq!(
        send_to(
            &process,
            handle,
            b"udp",
            SendFlags(1),
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
        ),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        provider.state.send_calls.load(Ordering::Relaxed),
        send_calls
    );
    assert_eq!(
        receive_data_from(&process, handle, 2, ReceiveFromFlags::PEEK),
        Ok(SocketOutcome::Completed(DatagramData {
            data: vec![7, 9],
            datagram_length: 4,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
        }))
    );
    let receive_from_calls = provider.state.receive_from_calls.load(Ordering::Relaxed);
    assert_eq!(
        receive_data_from(
            &process,
            handle,
            MAX_UDP_DATAGRAM_SIZE as usize + 1,
            ReceiveFromFlags::NONE,
        ),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        provider.state.receive_from_calls.load(Ordering::Relaxed),
        receive_from_calls
    );
    assert_eq!(
        receive_data_from(&process, handle, 2, ReceiveFromFlags(2)),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        provider.state.receive_from_calls.load(Ordering::Relaxed),
        receive_from_calls
    );
    for (length, copied, received, datagram_length) in [
        (4, &[7][..], 1, 4),
        (2, &[7], 1, 4),
        (2, &[7, 9], 3, 3),
        (2, &[7, 9], 2, 1),
        (2, &[7, 9], 2, MAX_UDP_DATAGRAM_SIZE as usize + 1),
    ] {
        provider.return_next_datagram_receive(
            copied,
            Ok(SocketOutcome::Completed(PlatformDatagramReceive {
                received,
                datagram_length,
                source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
            })),
        );
        assert_eq!(
            receive_data_from(&process, handle, length, ReceiveFromFlags::NONE),
            Err(BrokerError::Internal)
        );
    }
    for source_ip in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(0, 1, 2, 3),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::BROADCAST,
    ] {
        provider.return_next_datagram_receive(
            &[7, 9],
            Ok(SocketOutcome::Completed(PlatformDatagramReceive {
                received: 2,
                datagram_length: 4,
                source_address: SocketAddrV4::new(source_ip, 49153),
            })),
        );
        assert_eq!(
            receive_data_from(&process, handle, 2, ReceiveFromFlags::NONE),
            Err(BrokerError::Internal)
        );
    }
    provider.return_next_datagram_receive(
        &[7, 9],
        Ok(SocketOutcome::Completed(PlatformDatagramReceive {
            received: 2,
            datagram_length: 4,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
        })),
    );
    assert_eq!(
        receive_data_from(&process, handle, 2, ReceiveFromFlags::NONE),
        Ok(SocketOutcome::Completed(DatagramData {
            data: vec![7, 9],
            datagram_length: 4,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
        }))
    );
    assert_eq!(
        connect(&process, handle, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53),),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    provider.fail_next_connect();
    assert_eq!(
        connect(&process, handle, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54),),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        status(&process, handle).unwrap().status,
        SocketConnectionStatus::Connected
    );
    assert_eq!(
        send_to(&process, handle, b"peer", SendFlags::NONE, None),
        Ok(SocketOutcome::Completed(4))
    );
    provider.fail_next_connect_indeterminate();
    assert_eq!(
        connect(&process, handle, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54),),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49152)),
            pending_error: None,
        })
    );
    assert_eq!(
        send_to(&process, handle, b"peer", SendFlags::NONE, None),
        Ok(SocketOutcome::Failed(
            SocketError::DestinationAddressRequired
        ))
    );
    assert_eq!(
        send_to(
            &process,
            handle,
            b"peer",
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54)),
        ),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    assert_eq!(
        receive_data_from(&process, handle, 1, ReceiveFromFlags::NONE),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    let shutdown_calls = provider.state.shutdown_calls.load(Ordering::Relaxed);
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::Both),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    assert_eq!(
        provider.state.shutdown_calls.load(Ordering::Relaxed),
        shutdown_calls
    );
    assert_eq!(
        connect(&process, handle, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54),),
        Ok(SocketOutcome::Failed(SocketError::Other))
    );
    assert_eq!(
        send_to(&process, handle, b"peer", SendFlags::NONE, None),
        Ok(SocketOutcome::Failed(
            SocketError::DestinationAddressRequired
        ))
    );
    process.close_object_reference(handle).unwrap();

    let handle = create(
        &process,
        CreateSocketRequest {
            address_family: AddressFamily::Ipv4,
            socket_type: SocketType::Datagram,
            protocol: IpProtocol::Udp,
            flags: FileOpenFlags::NONE,
        },
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        send(&process, handle, b"x", SendFlags::NONE),
        Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
    );
    assert_eq!(
        listen(&process, handle, 1),
        Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
    );
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::Abort),
        Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
    );
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::Both),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    process.close_object_reference(handle).unwrap();
    assert_eq!(
        provider.state.connect_calls.load(Ordering::Relaxed),
        connect_calls_before + 3
    );
    assert!(
        provider.state.connect_source_addresses.lock().unwrap()[connect_sources_before..]
            .iter()
            .all(Option::is_none)
    );
}

fn check_udp_status_validates_local_address(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let unbound = create(
        &process,
        CreateSocketRequest {
            address_family: AddressFamily::Ipv4,
            socket_type: SocketType::Datagram,
            protocol: IpProtocol::Udp,
            flags: FileOpenFlags::NONE,
        },
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49152)),
            pending_error: None,
        });
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(status(&process, unbound), Err(BrokerError::Internal));
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    process.close_object_reference(unbound).unwrap();

    for platform_status in [
        SocketConnectionStatus::Connecting,
        SocketConnectionStatus::Failed(SocketError::ConnectionRefused),
    ] {
        let invalid = create(
            &process,
            create_udp_request(),
            Arc::new(TestReadinessSink::default()),
        )
        .unwrap();
        provider
            .state
            .status_responses
            .lock()
            .unwrap()
            .push_back(PlatformSocketStatus {
                status: platform_status,
                local_address: None,
                pending_error: None,
            });
        let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
        assert_eq!(status(&process, invalid), Err(BrokerError::Internal));
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired_before + 1
        );
        let status_calls = provider.state.status_calls.load(Ordering::Relaxed);
        assert_eq!(
            status(&process, invalid),
            Ok(PlatformSocketStatus {
                status: SocketConnectionStatus::Failed(SocketError::Other),
                local_address: None,
                pending_error: None,
            })
        );
        assert_eq!(
            provider.state.status_calls.load(Ordering::Relaxed),
            status_calls
        );
        process.close_object_reference(invalid).unwrap();
    }

    let handle = create(
        &process,
        CreateSocketRequest {
            address_family: AddressFamily::Ipv4,
            socket_type: SocketType::Datagram,
            protocol: IpProtocol::Udp,
            flags: FileOpenFlags::NONE,
        },
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        send_to(
            &process,
            handle,
            b"x",
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
        ),
        Ok(SocketOutcome::Completed(1))
    );
    let reserved_address = status(&process, handle).unwrap().local_address.unwrap();
    let changed_port = if reserved_address.port() == u16::MAX {
        reserved_address.port() - 1
    } else {
        reserved_address.port() + 1
    };
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, changed_port)),
            pending_error: None,
        });
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(status(&process, handle), Err(BrokerError::Internal));
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    let status_calls = provider.state.status_calls.load(Ordering::Relaxed);
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(reserved_address),
            pending_error: None,
        })
    );
    assert_eq!(
        provider.state.status_calls.load(Ordering::Relaxed),
        status_calls
    );
    let connect_calls = provider.state.connect_calls.load(Ordering::Relaxed);
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::Other))
    );
    assert_eq!(
        provider.state.connect_calls.load(Ordering::Relaxed),
        connect_calls
    );
    process.close_object_reference(handle).unwrap();

    let exact = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let exact_address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 40000);
    assert_eq!(
        bind(&process, exact, exact_address),
        Ok(SocketOutcome::Completed(exact_address))
    );
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, exact_address.port())),
            pending_error: None,
        });
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(
        status(&process, exact),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(exact_address),
            pending_error: None,
        })
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before
    );
    process.close_object_reference(exact).unwrap();

    for invalid_ip in [Ipv4Addr::new(192, 168, 1, 10), HOST_GATEWAY_IPV4_ADDRESS] {
        let external_local = create(
            &process,
            create_udp_request(),
            Arc::new(TestReadinessSink::default()),
        )
        .unwrap();
        let SocketOutcome::Completed(wildcard_address) = bind(
            &process,
            external_local,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        )
        .unwrap() else {
            panic!("guest UDP wildcard bind failed");
        };
        provider
            .state
            .status_responses
            .lock()
            .unwrap()
            .push_back(PlatformSocketStatus {
                status: SocketConnectionStatus::Unconnected,
                local_address: Some(SocketAddrV4::new(invalid_ip, wildcard_address.port())),
                pending_error: None,
            });
        let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
        assert_eq!(status(&process, external_local), Err(BrokerError::Internal));
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired_before + 1
        );
        process.close_object_reference(external_local).unwrap();
    }

    for observed_ip in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        GUEST_IPV4_ADDRESS,
    ] {
        let wildcard = create(
            &process,
            create_udp_request(),
            Arc::new(TestReadinessSink::default()),
        )
        .unwrap();
        let SocketOutcome::Completed(wildcard_address) = bind(
            &process,
            wildcard,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        )
        .unwrap() else {
            panic!("guest UDP wildcard bind failed");
        };
        let observed_address = SocketAddrV4::new(observed_ip, wildcard_address.port());
        provider
            .state
            .status_responses
            .lock()
            .unwrap()
            .push_back(PlatformSocketStatus {
                status: SocketConnectionStatus::Unconnected,
                local_address: Some(observed_address),
                pending_error: None,
            });
        let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
        assert_eq!(
            status(&process, wildcard),
            Ok(PlatformSocketStatus {
                status: SocketConnectionStatus::Unconnected,
                local_address: Some(observed_address),
                pending_error: None,
            })
        );
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired_before
        );
        process.close_object_reference(wildcard).unwrap();
    }
}

fn check_server_socket_operations(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let readiness = Arc::new(TestReadinessSink::default());
    let listener = create(&process, create_request(), readiness.clone()).unwrap();
    let non_loopback = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 8080);
    let binds_before = provider.state.binds.lock().unwrap().len();
    assert_eq!(
        bind(&process, listener, non_loopback),
        Ok(SocketOutcome::Failed(SocketError::AddressNotAvailable))
    );
    assert_eq!(provider.state.binds.lock().unwrap().len(), binds_before);

    let requested_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let SocketOutcome::Completed(local_address) =
        bind(&process, listener, requested_address).unwrap()
    else {
        panic!("guest TCP bind failed");
    };
    assert!(local_address.ip().is_loopback());
    assert_ne!(local_address.port(), 0);
    assert_eq!(
        status(&process, listener),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(local_address),
            pending_error: None,
        })
    );
    assert_eq!(
        listen(&process, listener, 128),
        Ok(SocketOutcome::Completed(local_address))
    );
    assert_eq!(
        listen(&process, listener, MAX_TCP_LISTEN_BACKLOG + 1),
        Err(BrokerError::UnsupportedOperation)
    );
    assert_eq!(
        connect(&process, listener, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::AlreadyConnected))
    );
    assert_eq!(
        shutdown(&process, listener, ShutdownMode::Write),
        Ok(SocketOutcome::Failed(SocketError::Listening))
    );
    assert!(matches!(
        accept(&process, listener, FileOpenFlags::NONE, readiness.clone()),
        Err(BrokerError::ResourceExhausted)
    ));
    assert_eq!(broker.core.pending_references.load(Ordering::Relaxed), 0);
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 1);
    assert_eq!(
        shutdown(&process, listener, ShutdownMode::StopListening),
        Ok(SocketOutcome::Completed(()))
    );
    assert_eq!(
        status(&process, listener),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::NotConnected),
            local_address: Some(local_address),
            pending_error: None,
        })
    );
    assert!(matches!(
        accept(&process, listener, FileOpenFlags::NONE, readiness.clone()),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    ));
    assert_eq!(
        connect(&process, listener, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );

    let competing_session = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let competitor = create(
        &competing_session,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        bind(&competing_session, competitor, local_address),
        Ok(SocketOutcome::Failed(SocketError::AddressInUse))
    );
    process.close_object_reference(listener).unwrap();
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 1);
    assert_eq!(
        bind(&competing_session, competitor, local_address),
        Ok(SocketOutcome::Completed(local_address))
    );
    competing_session
        .close_object_reference(competitor)
        .unwrap();
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 0);

    let auto_bound = create(&process, create_request(), readiness).unwrap();
    let SocketOutcome::Completed(auto_bound_address) = listen(&process, auto_bound, 0).unwrap()
    else {
        panic!("automatic TCP listen failed");
    };
    assert_ne!(auto_bound_address.port(), 0);
    assert_eq!(
        provider.state.binds.lock().unwrap().last(),
        Some(&auto_bound_address)
    );
    process.close_object_reference(auto_bound).unwrap();
}

#[test]
fn racing_receives_claim_both_pending_udp_errors_before_shutdown() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(provider.clone());
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::Read),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    let receive = || receive_data_from(&process, handle, 1, ReceiveFromFlags::NONE);
    for _ in 0..128 {
        set_error(&process, handle, SocketError::TimedOut).unwrap();
        provider.return_next_status(
            SocketConnectionStatus::Unconnected,
            Some(SocketError::ConnectionRefused),
        );
        let starting = AtomicUsize::new(0);
        let race = || {
            starting.fetch_add(1, Ordering::SeqCst);
            while starting.load(Ordering::SeqCst) != 2 {
                core::hint::spin_loop();
            }
            receive()
        };
        let (first, second) = std::thread::scope(|scope| {
            let reader = scope.spawn(race);
            let result = race();
            (result, reader.join().unwrap())
        });
        let timed_out = Ok(SocketOutcome::Failed(SocketError::TimedOut));
        let refused = Ok(SocketOutcome::Failed(SocketError::ConnectionRefused));
        assert!(
            (first == timed_out && second == refused) || (first == refused && second == timed_out),
            "unexpected receive results: {first:?}, {second:?}"
        );
    }
    assert_eq!(receive(), Ok(SocketOutcome::Failed(SocketError::Shutdown)));
}

#[test]
fn in_flight_datagram_receive_observes_shutdown_after_retirement() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(provider.clone());
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    let object = process
        .authorized_object(handle, ObjectRights::WAIT)
        .unwrap();
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::Read),
        Ok(SocketOutcome::Completed(()))
    );
    provider.fail_next_connect_indeterminate();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Err(BrokerError::Internal)
    );

    // Resume the transport step of a receive that started before shutdown.
    assert_eq!(
        transport_receive_from(
            &object,
            &mut [0u8; 1].as_mut_slice(),
            ReceiveFromFlags::NONE
        ),
        Ok(SocketOutcome::Failed(SocketError::Shutdown))
    );
}

#[test]
fn read_shutdown_reports_pending_udp_error_during_reconnect() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(provider.clone());
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::Read),
        Ok(SocketOutcome::Completed(()))
    );
    provider.return_next_status(
        SocketConnectionStatus::Connected,
        Some(SocketError::ConnectionRefused),
    );

    // Hold a reconnect that will leave the old peer and its error intact.
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.connect_block.lock().unwrap() = Some((started_tx, release_rx));
    provider.fail_next_connect();
    std::thread::scope(|scope| {
        let reconnect = scope.spawn(|| connect(&process, handle, loopback_address()));
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let receive = || receive_data_from(&process, handle, 1, ReceiveFromFlags::NONE);
        let results = [receive(), receive()];
        release_tx.send(()).unwrap();
        assert_eq!(reconnect.join().unwrap(), Err(BrokerError::Internal));
        assert_eq!(
            results,
            [
                Ok(SocketOutcome::Failed(SocketError::ConnectionRefused)),
                Ok(SocketOutcome::Failed(SocketError::Shutdown)),
            ]
        );
    });
}

#[test]
fn udp_state_waits_for_connect() {
    let provider = Arc::new(TestSocketProvider::default());
    // A wildcard binding sends to loopback from loopback.
    check_udp_state_waits_for_connect(
        &provider,
        &provider.state.connect_block,
        Ipv4Addr::LOCALHOST,
    );
}

#[test]
fn udp_state_waits_for_host_source() {
    let provider = Arc::new(TestSocketProvider::host());
    // Core reads the source the host chose after the platform connect returns.
    provider.report_connect_address_once(Some(SocketAddrV4::new(
        HOST_CONNECT_SOURCE,
        UDP_CONNECT_TEST_PORT,
    )));
    check_udp_state_waits_for_connect(
        &provider,
        &provider.state.local_address_block,
        HOST_CONNECT_SOURCE,
    );
}

#[test]
fn udp_send_reports_an_error_queued_while_it_waits_for_connect() {
    let provider = Arc::new(TestSocketProvider::default());
    let broker = test_broker(provider.clone());
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let object = process
        .authorized_object(handle, ObjectRights::WRITE)
        .unwrap();

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.connect_block.lock().unwrap() = Some((started_tx, release_rx));
    std::thread::scope(|scope| {
        let connecting = scope.spawn(|| connect(&process, handle, loopback_address()));
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let send = scope.spawn(|| send_to(&process, handle, b"x", SendFlags::NONE, None));
        std::thread::sleep(Duration::from_millis(100));
        // A concurrent query moves the transport's error to the socket's queue.
        *provider.state.status_responses.lock().unwrap() =
            std::collections::VecDeque::from([PlatformSocketStatus {
                status: SocketConnectionStatus::Unconnected,
                local_address: None,
                pending_error: Some(SocketError::ConnectionRefused),
            }]);
        refresh(&object, true);
        release_tx.send(()).unwrap();
        assert_eq!(
            connecting.join().unwrap(),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
        );
        assert_eq!(
            send.join().unwrap(),
            Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
        );
    });
    assert_eq!(provider.state.send_calls.load(Ordering::Relaxed), 0);
}

const UDP_CONNECT_TEST_PORT: u16 = 40_000;

/// Checks that while a UDP connect pauses at `block`, after it reaches the
/// platform, reads of the socket's connection state wait for core to record
/// the connect, and then see the peer and a local address at `source`.
fn check_udp_state_waits_for_connect(
    provider: &Arc<TestSocketProvider>,
    block: &StdMutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    source: Ipv4Addr,
) {
    let broker = test_broker(provider.clone());
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, UDP_CONNECT_TEST_PORT);
    assert_eq!(
        bind(&process, handle, wildcard),
        Ok(SocketOutcome::Completed(wildcard))
    );
    let peer = loopback_address();

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *block.lock().unwrap() = Some((started_tx, release_rx));
    std::thread::scope(|scope| {
        let connecting = scope.spawn(|| connect(&process, handle, peer));
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let check = scope.spawn(|| check_connect(&process, handle));
        let peer_name = scope.spawn(|| get_name(&process, handle, true));
        let local_name = scope.spawn(|| get_name(&process, handle, false));
        let send = scope.spawn(|| send_to(&process, handle, b"x", SendFlags::NONE, None));
        let read_shutdown = scope.spawn(|| shutdown(&process, handle, ShutdownMode::Read));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!check.is_finished());
        assert!(!peer_name.is_finished());
        assert!(!local_name.is_finished());
        assert!(!send.is_finished());
        assert!(!read_shutdown.is_finished());
        release_tx.send(()).unwrap();
        assert_eq!(
            connecting.join().unwrap(),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
        );
        assert_eq!(
            check.join().unwrap(),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
        );
        assert_eq!(peer_name.join().unwrap(), Ok(Some(peer)));
        assert_eq!(
            local_name.join().unwrap(),
            Ok(Some(SocketAddrV4::new(source, UDP_CONNECT_TEST_PORT)))
        );
        assert_eq!(send.join().unwrap(), Ok(SocketOutcome::Completed(1)));
        assert_eq!(
            read_shutdown.join().unwrap(),
            Ok(SocketOutcome::Completed(()))
        );
    });
}

fn check_concurrent_udp_status_does_not_regress_connection(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = Arc::new(
        broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
    );
    let handle = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    *provider.state.status_responses.lock().unwrap() =
        std::collections::VecDeque::from([PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: None,
            pending_error: None,
        }]);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));

    let status_session = Arc::clone(&process);
    let in_flight = std::thread::spawn(move || status(&status_session, handle).unwrap());
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    let local_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic UDP bind was not recorded");
    // The connect bound the socket at a wildcard address after the status
    // query started, so the retry refines the local address.
    let refined_local_address =
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 4), local_address.port());
    *provider.state.status_responses.lock().unwrap() =
        std::collections::VecDeque::from([PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(refined_local_address),
            pending_error: None,
        }]);
    release_tx.send(()).unwrap();
    let stale = in_flight.join().unwrap();
    assert_eq!(stale.status, SocketConnectionStatus::Connected);
    assert_eq!(stale.local_address, Some(refined_local_address));
    assert_eq!(stale.pending_error, None);
    // The connect records the loopback source of the wildcard binding.
    let connected_local_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_address.port());

    let next_local_address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), local_address.port());
    let stale_local_address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), local_address.port());
    *provider.state.status_responses.lock().unwrap() = std::collections::VecDeque::from([
        PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(stale_local_address),
            pending_error: Some(SocketError::ConnectionRefused),
        },
        PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(next_local_address),
            pending_error: Some(SocketError::NetworkUnreachable),
        },
    ]);
    let status_calls = provider.state.status_calls.load(Ordering::Relaxed);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));
    let status_session = Arc::clone(&process);
    let in_flight = std::thread::spawn(move || status(&status_session, handle).unwrap());
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        connect(&process, handle, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 54),),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    release_tx.send(()).unwrap();
    let status_with_error = in_flight.join().unwrap();
    assert_eq!(
        status_with_error.pending_error,
        Some(SocketError::ConnectionRefused)
    );
    assert_eq!(
        status_with_error.local_address,
        Some(connected_local_address)
    );
    assert_eq!(
        provider.state.status_calls.load(Ordering::Relaxed),
        status_calls + 1
    );
    let next_status = status(&process, handle).unwrap();
    assert_eq!(
        next_status.pending_error,
        Some(SocketError::NetworkUnreachable)
    );
    assert_eq!(next_status.local_address, Some(next_local_address));
    assert_eq!(
        status(&process, handle).unwrap().status,
        SocketConnectionStatus::Connected
    );

    provider.fail_next_status();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));
    let status_session = Arc::clone(&process);
    let in_flight = std::thread::spawn(move || status(&status_session, handle));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    provider.fail_next_connect_indeterminate();
    assert_eq!(
        connect(&process, handle, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 55),),
        Err(BrokerError::Internal)
    );
    release_tx.send(()).unwrap();
    assert_eq!(
        in_flight.join().unwrap(),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(next_local_address),
            pending_error: None,
        })
    );
}

fn check_failed_listener_shutdown_preserves_state(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert!(matches!(
        listen(&process, handle, 8),
        Ok(SocketOutcome::Completed(_))
    ));
    provider.fail_next_shutdown();
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::StopListening),
        Err(BrokerError::ResourceExhausted)
    );
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::AlreadyConnected))
    );
    process.close_object_reference(handle).unwrap();
}

fn check_listener_shutdown_does_not_race_listen(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = Arc::new(
        broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
    );
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.listen_block.lock().unwrap() = Some((started_tx, release_rx));

    let listen_session = Arc::clone(&process);
    let listening = std::thread::spawn(move || listen(&listen_session, handle, 8));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let shutdown_calls = provider.state.shutdown_calls.load(Ordering::Relaxed);
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::StopListening),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    assert_eq!(
        provider.state.shutdown_calls.load(Ordering::Relaxed),
        shutdown_calls
    );
    release_tx.send(()).unwrap();
    assert!(matches!(
        listening.join().unwrap(),
        Ok(SocketOutcome::Completed(_))
    ));
    assert_eq!(
        shutdown(&process, handle, ShutdownMode::StopListening),
        Ok(SocketOutcome::Completed(()))
    );
    process.close_object_reference(handle).unwrap();
}

fn check_socket_quotas(broker: &TestBroker) {
    let first = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let second = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let third = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let first_handle = create(
        &first,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        create(
            &first,
            create_request(),
            Arc::new(TestReadinessSink::default())
        ),
        Err(BrokerError::ResourceExhausted)
    );
    let second_handle = create(
        &second,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        create(
            &third,
            create_request(),
            Arc::new(TestReadinessSink::default())
        ),
        Err(BrokerError::ResourceExhausted)
    );
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 2);
    first.close_object_reference(first_handle).unwrap();
    second.close_object_reference(second_handle).unwrap();
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 0);
}

/// Blocks the first publication after `started` is set, reporting it on
/// `started` and waiting for `release`.
struct BlockingReadinessSink {
    started: StdMutex<Option<mpsc::Sender<()>>>,
    release: StdMutex<mpsc::Receiver<()>>,
    retired: AtomicUsize,
}

impl ReadinessSink for BlockingReadinessSink {
    fn max_tracked_objects(&self) -> usize {
        usize::MAX
    }

    fn publish(&self, _handle: ObjectHandle, _readiness: ReadinessFlags) -> Result<()> {
        let Some(started) = self.started.lock().unwrap().take() else {
            return Ok(());
        };
        started.send(()).map_err(|_| BrokerError::Internal)?;
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| BrokerError::Internal)
    }

    fn republish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> Result<()> {
        self.publish(handle, readiness)
    }

    fn retire(&self, _handle: ObjectHandle) {
        self.retired.fetch_add(1, Ordering::Relaxed);
    }
}

fn check_quota_waits_for_deferred_retirement(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let readiness = Arc::new(BlockingReadinessSink {
        started: StdMutex::new(None),
        release: StdMutex::new(release_rx),
        retired: AtomicUsize::new(0),
    });
    let handle = create(&process, create_request(), readiness.clone()).unwrap();
    *readiness.started.lock().unwrap() = Some(started_tx);
    let registration = provider
        .state
        .live_readiness
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    let publisher = std::thread::spawn(move || registration.publish(ReadinessFlags::READ));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    process.close_object_reference(handle).unwrap();
    assert_eq!(readiness.retired.load(Ordering::Relaxed), 0);
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 1);
    assert_eq!(process_reserved_sockets(&process), 1);

    release_tx.send(()).unwrap();
    publisher.join().unwrap();
    assert_eq!(readiness.retired.load(Ordering::Relaxed), 1);
    assert_eq!(broker.core.reserved_sockets.load(Ordering::Relaxed), 0);
    assert_eq!(process_reserved_sockets(&process), 0);
    *provider.state.live_readiness.lock().unwrap() = None;
}

fn check_connect_errors_classify_peer_state(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let retryable = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let calls_before = provider.state.connect_calls.load(Ordering::Relaxed);
    provider.fail_next_connect();
    assert_eq!(
        connect(&process, retryable, loopback_address()),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        status(&process, retryable).unwrap().status,
        SocketConnectionStatus::Unconnected
    );
    assert_eq!(
        connect(&process, retryable, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    process.close_object_reference(retryable).unwrap();

    let poisoned = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let retired_before_poisoned = provider.state.retired_sockets.load(Ordering::Relaxed);
    provider.fail_next_connect_indeterminate();
    assert_eq!(
        connect(&process, poisoned, loopback_address()),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_poisoned + 1
    );
    let poisoned_local_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic TCP bind was not recorded");
    assert_eq!(
        connect(&process, poisoned, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::ConnectionAborted))
    );
    assert_eq!(
        status(&process, poisoned),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(poisoned_local_address),
            pending_error: None,
        })
    );
    let sent_before = provider.state.sent.lock().unwrap().len();
    assert_eq!(
        send(&process, poisoned, &[1], SendFlags::NONE),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    assert_eq!(provider.state.sent.lock().unwrap().len(), sent_before);
    assert_eq!(
        receive_data(&process, poisoned, 1, ReceiveFlags::NONE, 0, 0),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    let shutdown_calls_before = provider.state.shutdown_calls.load(Ordering::Relaxed);
    assert_eq!(
        shutdown(&process, poisoned, ShutdownMode::Both),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    assert_eq!(
        provider.state.shutdown_calls.load(Ordering::Relaxed),
        shutdown_calls_before
    );
    assert_eq!(
        set_option(&process, poisoned, SocketOptionValue::NoDelay(true)),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        get_option(&process, poisoned, SocketOptionName::NoDelay),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        bind(&process, poisoned, loopback_address()),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    assert_eq!(
        listen(&process, poisoned, 1),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    process.close_object_reference(poisoned).unwrap();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_poisoned + 1
    );

    let poisoned_datagram = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let retired_before_datagram = provider.state.retired_sockets.load(Ordering::Relaxed);
    provider.fail_next_connect_indeterminate();
    assert_eq!(
        connect(&process, poisoned_datagram, loopback_address()),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_datagram + 1
    );
    let status_calls_before = provider.state.status_calls.load(Ordering::Relaxed);
    assert_eq!(
        status(&process, poisoned_datagram).unwrap().status,
        SocketConnectionStatus::Failed(SocketError::Other)
    );
    assert_eq!(
        provider.state.status_calls.load(Ordering::Relaxed),
        status_calls_before
    );
    process.close_object_reference(poisoned_datagram).unwrap();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_datagram + 1
    );

    let invalid_status = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let retired_before_invalid_status = provider.state.retired_sockets.load(Ordering::Relaxed);
    provider.return_unconnected_connect_once();
    assert_eq!(
        connect(&process, invalid_status, loopback_address()),
        Err(BrokerError::Internal)
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_invalid_status + 1
    );
    assert_eq!(
        status(&process, invalid_status).unwrap().status,
        SocketConnectionStatus::Failed(SocketError::Other)
    );
    process.close_object_reference(invalid_status).unwrap();
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before_invalid_status + 1
    );
    assert_eq!(
        provider.state.connect_calls.load(Ordering::Relaxed),
        calls_before + 5
    );
}

fn check_concurrent_status_preserves_terminal_state(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = Arc::new(
        broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
    );
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );

    let local_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic TCP bind was not recorded");
    let platform_local_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_address.port());
    *provider.state.status_responses.lock().unwrap() = std::collections::VecDeque::from([
        PlatformSocketStatus {
            status: SocketConnectionStatus::Connecting,
            local_address: None,
            pending_error: None,
        },
        PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(platform_local_address),
            pending_error: Some(SocketError::ConnectionReset),
        },
    ]);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));

    let first_session = Arc::clone(&process);
    let first = std::thread::spawn(move || status(&first_session, handle).unwrap());
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    assert_eq!(
        status(&process, handle).unwrap(),
        PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(platform_local_address),
            pending_error: Some(SocketError::ConnectionReset),
        }
    );
    release_tx.send(()).unwrap();
    assert_eq!(
        first.join().unwrap(),
        PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(platform_local_address),
            pending_error: None,
        }
    );
    process.close_object_reference(handle).unwrap();

    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    let local_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic TCP bind was not recorded");
    let platform_local_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_address.port());
    *provider.state.status_responses.lock().unwrap() = std::collections::VecDeque::from([
        PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: None,
            pending_error: None,
        },
        PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(platform_local_address),
            pending_error: None,
        },
    ]);
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));
    let first_session = Arc::clone(&process);
    let first = std::thread::spawn(move || status(&first_session, handle));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(platform_local_address),
            pending_error: None,
        })
    );
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    release_tx.send(()).unwrap();
    assert_eq!(first.join().unwrap(), Err(BrokerError::Internal));
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    assert_eq!(
        status(&process, handle),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(platform_local_address),
            pending_error: None,
        })
    );
    process.close_object_reference(handle).unwrap();

    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    let local_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic TCP bind was not recorded");
    let platform_local_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_address.port());
    *provider.state.status_responses.lock().unwrap() = std::collections::VecDeque::from([
        PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(platform_local_address),
            pending_error: None,
        },
        PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(platform_local_address),
            pending_error: None,
        },
    ]);
    provider.fail_next_status();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));
    let status_session = Arc::clone(&process);
    let in_flight = std::thread::spawn(move || status(&status_session, handle));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(status(&process, handle), Err(BrokerError::Internal));
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    release_tx.send(()).unwrap();
    assert_eq!(
        in_flight.join().unwrap(),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(platform_local_address),
            pending_error: None,
        })
    );
    process.close_object_reference(handle).unwrap();
}

fn check_stream_status_validates_local_address(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let valid = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    let SocketOutcome::Completed(wildcard_address) =
        bind(&process, valid, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap()
    else {
        panic!("guest TCP wildcard bind failed");
    };
    assert_eq!(
        connect(&process, valid, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    let observed_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, wildcard_address.port());
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(wildcard_address),
            pending_error: None,
        });
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(
        status(&process, valid),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(wildcard_address),
            pending_error: None,
        })
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before
    );
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(observed_address),
            pending_error: None,
        });
    assert_eq!(
        status(&process, valid),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(observed_address),
            pending_error: None,
        })
    );
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before
    );
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: Some(SocketAddrV4::new(
                Ipv4Addr::new(192, 168, 1, 10),
                observed_address.port(),
            )),
            pending_error: None,
        });
    assert_eq!(status(&process, valid), Err(BrokerError::Internal));
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    process.close_object_reference(valid).unwrap();

    let missing_local = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, missing_local, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    {
        let object = process
            .authorized_object(missing_local, ObjectRights::WRITE)
            .unwrap();
        let mut object = object.write();
        let ObjectEntry::Socket(socket) = &mut *object else {
            panic!("socket handle resolved to another object kind");
        };
        socket.local_address = None;
    }
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: None,
            pending_error: None,
        });
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(status(&process, missing_local), Err(BrokerError::Internal));
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    process.close_object_reference(missing_local).unwrap();

    let invalid_status = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, invalid_status, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    let reserved_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic TCP bind was not recorded");
    let observed_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, reserved_address.port());
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Unconnected,
            local_address: Some(observed_address),
            pending_error: None,
        });
    let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
    assert_eq!(status(&process, invalid_status), Err(BrokerError::Internal));
    assert_eq!(
        provider.state.retired_sockets.load(Ordering::Relaxed),
        retired_before + 1
    );
    assert_eq!(
        status(&process, invalid_status),
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::Other),
            local_address: Some(observed_address),
            pending_error: None,
        })
    );
    process.close_object_reference(invalid_status).unwrap();

    for (platform_connection_status, observed_ip, wrong_port) in [
        (
            SocketConnectionStatus::Connected,
            Ipv4Addr::new(10, 0, 0, 1),
            false,
        ),
        (
            SocketConnectionStatus::Unconnected,
            Ipv4Addr::new(10, 0, 0, 1),
            false,
        ),
        (
            SocketConnectionStatus::Connected,
            HOST_GATEWAY_IPV4_ADDRESS,
            false,
        ),
        (SocketConnectionStatus::Connected, Ipv4Addr::LOCALHOST, true),
    ] {
        let handle = create(
            &process,
            create_request(),
            Arc::new(TestReadinessSink::default()),
        )
        .unwrap();
        let SocketOutcome::Completed(wildcard_address) = bind(
            &process,
            handle,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        )
        .unwrap() else {
            panic!("guest TCP wildcard bind failed");
        };
        assert_eq!(
            connect(&process, handle, loopback_address()),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
        );
        let observed_port = if wrong_port {
            if wildcard_address.port() == u16::MAX {
                wildcard_address.port() - 1
            } else {
                wildcard_address.port() + 1
            }
        } else {
            wildcard_address.port()
        };
        provider
            .state
            .status_responses
            .lock()
            .unwrap()
            .push_back(PlatformSocketStatus {
                status: platform_connection_status,
                local_address: Some(SocketAddrV4::new(observed_ip, observed_port)),
                pending_error: None,
            });

        let retired_before = provider.state.retired_sockets.load(Ordering::Relaxed);
        assert_eq!(status(&process, handle), Err(BrokerError::Internal));
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired_before + 1
        );
        let status_calls = provider.state.status_calls.load(Ordering::Relaxed);
        assert_eq!(
            status(&process, handle),
            Ok(PlatformSocketStatus {
                status: SocketConnectionStatus::Failed(SocketError::Other),
                local_address: Some(wildcard_address),
                pending_error: None,
            })
        );
        assert_eq!(
            provider.state.status_calls.load(Ordering::Relaxed),
            status_calls
        );
        assert_eq!(
            send(&process, handle, &[1], SendFlags::NONE),
            Ok(SocketOutcome::Failed(SocketError::NotConnected))
        );
        process.close_object_reference(handle).unwrap();
        assert_eq!(
            provider.state.retired_sockets.load(Ordering::Relaxed),
            retired_before + 1
        );
    }
}

fn check_terminal_stream_status_preserves_refined_address(
    broker: &TestBroker,
    provider: &TestSocketProvider,
) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, handle, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );

    let local_address = *provider
        .state
        .binds
        .lock()
        .unwrap()
        .last()
        .expect("automatic TCP bind was not recorded");
    let observed_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, local_address.port());
    provider
        .state
        .status_responses
        .lock()
        .unwrap()
        .push_back(PlatformSocketStatus {
            status: SocketConnectionStatus::Failed(SocketError::TimedOut),
            local_address: Some(observed_address),
            pending_error: None,
        });

    let expected = PlatformSocketStatus {
        status: SocketConnectionStatus::Failed(SocketError::TimedOut),
        local_address: Some(observed_address),
        pending_error: None,
    };
    assert_eq!(status(&process, handle), Ok(expected));
    assert_eq!(status(&process, handle), Ok(expected));
}

fn check_pending_errors_and_readiness(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let new_socket =
        |request| create(&process, request, Arc::new(TestReadinessSink::default())).unwrap();
    let unconnected = ReadinessFlags::WRITE | ReadinessFlags::CLOSED;

    // Set errors are reported newest first, and readiness reports them.
    let stream = new_socket(create_request());
    assert_eq!(process.check_readiness(stream), Ok(unconnected));
    for error in [
        SocketError::ConnectionRefused,
        SocketError::TimedOut,
        SocketError::NetworkUnreachable,
    ] {
        set_error(&process, stream, error).unwrap();
    }
    assert_eq!(
        process.check_readiness(stream),
        Ok(unconnected | ReadinessFlags::ERROR)
    );
    assert_eq!(
        take_error(&process, stream),
        Ok(Some(SocketError::NetworkUnreachable))
    );
    assert_eq!(
        take_error(&process, stream),
        Ok(Some(SocketError::TimedOut))
    );
    assert_eq!(take_error(&process, stream), Ok(None));
    assert_eq!(process.check_readiness(stream), Ok(unconnected));

    // A readiness check queues a connection's error, which follows the data
    // received before it.
    assert_eq!(
        connect(&process, stream, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider.return_next_status(
        SocketConnectionStatus::Connected,
        Some(SocketError::ConnectionReset),
    );
    assert!(
        process
            .check_readiness(stream)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    );
    assert_eq!(
        receive_data(&process, stream, 2, ReceiveFlags::NONE, 0, 0),
        Ok(SocketOutcome::Completed(StreamData::Received(vec![7, 9])))
    );
    provider.return_next_stream_receive(
        &[],
        Ok(SocketOutcome::Completed(PlatformStreamReceive::EndOfStream)),
    );
    assert_eq!(
        receive_data(&process, stream, 2, ReceiveFlags::NONE, 0, 0),
        Ok(SocketOutcome::Completed(StreamData::EndOfStream))
    );
    assert_eq!(
        take_error(&process, stream),
        Ok(Some(SocketError::ConnectionReset))
    );
    assert_eq!(take_error(&process, stream), Ok(None));
    assert!(
        !process
            .check_readiness(stream)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    );
    process.close_object_reference(stream).unwrap();

    // `check_connect` claims a queued connection failure.
    let failed = new_socket(create_request());
    assert_eq!(
        connect(&process, failed, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider.return_next_status(
        SocketConnectionStatus::Failed(SocketError::ConnectionRefused),
        None,
    );
    assert_eq!(
        process.check_readiness(failed),
        Ok(ReadinessFlags::READ
            | ReadinessFlags::WRITE
            | ReadinessFlags::HANGUP
            | ReadinessFlags::CLOSED
            | ReadinessFlags::ERROR)
    );
    assert_eq!(
        check_connect(&process, failed),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(take_error(&process, failed), Ok(None));
    assert_eq!(process.check_readiness(failed), Ok(unconnected));
    process.close_object_reference(failed).unwrap();

    // Once another operation reports the failure, `check_connect` reports
    // that the connection was aborted.
    let reported = new_socket(create_request());
    assert_eq!(
        connect(&process, reported, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider.return_next_status(
        SocketConnectionStatus::Failed(SocketError::ConnectionRefused),
        None,
    );
    assert_eq!(
        take_error(&process, reported),
        Ok(Some(SocketError::ConnectionRefused))
    );
    assert_eq!(
        check_connect(&process, reported),
        Ok(SocketOutcome::Failed(SocketError::ConnectionAborted))
    );
    process.close_object_reference(reported).unwrap();

    // A datagram transfer reports a set error before a queued one.
    let datagram = new_socket(create_udp_request());
    assert_eq!(
        connect(&process, datagram, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    provider.return_next_status(
        SocketConnectionStatus::Connected,
        Some(SocketError::NetworkUnreachable),
    );
    assert_eq!(
        check_connect(&process, datagram),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    set_error(&process, datagram, SocketError::ConnectionRefused).unwrap();
    // An invalid destination fails a send before a pending error, which stays
    // pending.
    for destination in [
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 53),
    ] {
        assert_eq!(
            send_to(&process, datagram, &[1], SendFlags::NONE, Some(destination)),
            Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
        );
    }
    assert_eq!(
        send_to(&process, datagram, &[1], SendFlags::NONE, None),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(
        receive_data_from(&process, datagram, 2, ReceiveFromFlags::NONE),
        Ok(SocketOutcome::Failed(SocketError::NetworkUnreachable))
    );
    assert_eq!(
        send_to(&process, datagram, &[1], SendFlags::NONE, None),
        Ok(SocketOutcome::Completed(1))
    );
    process.close_object_reference(datagram).unwrap();

    // So does a missing destination on an unconnected socket, or one that a
    // socket bound to loopback cannot reach.
    let unconnected_datagram = new_socket(create_udp_request());
    set_error(
        &process,
        unconnected_datagram,
        SocketError::ConnectionRefused,
    )
    .unwrap();
    let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40001);
    assert_eq!(
        bind(&process, unconnected_datagram, loopback),
        Ok(SocketOutcome::Completed(loopback))
    );
    assert_eq!(
        send_to(&process, unconnected_datagram, &[1], SendFlags::NONE, None),
        Ok(SocketOutcome::Failed(
            SocketError::DestinationAddressRequired
        ))
    );
    assert_eq!(
        send_to(
            &process,
            unconnected_datagram,
            &[1],
            SendFlags::NONE,
            Some(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 53)),
        ),
        Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
    );
    assert_eq!(
        take_error(&process, unconnected_datagram),
        Ok(Some(SocketError::ConnectionRefused))
    );
    process
        .close_object_reference(unconnected_datagram)
        .unwrap();

    // A send on a socket shut down for writing reports the transport's error
    // before the shutdown.
    let shut_down_datagram = new_socket(create_udp_request());
    assert_eq!(
        connect(&process, shut_down_datagram, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(
        shutdown(&process, shut_down_datagram, ShutdownMode::Write),
        Ok(SocketOutcome::Completed(()))
    );
    provider.return_next_status(
        SocketConnectionStatus::Connected,
        Some(SocketError::ConnectionRefused),
    );
    for expected in [SocketError::ConnectionRefused, SocketError::Shutdown] {
        assert_eq!(
            send_to(&process, shut_down_datagram, &[1], SendFlags::NONE, None),
            Ok(SocketOutcome::Failed(expected))
        );
    }
    process.close_object_reference(shut_down_datagram).unwrap();

    // So does a send that the transport finds shut down, as after a
    // concurrent shutdown.
    let racing_datagram = new_socket(create_udp_request());
    assert_eq!(
        connect(&process, racing_datagram, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    provider.return_next_status(
        SocketConnectionStatus::Connected,
        Some(SocketError::ConnectionRefused),
    );
    provider.fail_next_send(SocketError::Shutdown);
    assert_eq!(
        send_to(&process, racing_datagram, &[1], SendFlags::NONE, None),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    process.close_object_reference(racing_datagram).unwrap();
    assert!(provider.state.status_responses.lock().unwrap().is_empty());
}

/// An error taken from the transport by one query is queued before another
/// query looks for one, including a datagram transfer's check of the queue.
/// And no query takes the transport's error while a datagram transfer is
/// between its check of the queue and its completion.
fn check_error_queries_wait_for_one_in_flight(broker: &TestBroker, provider: &TestSocketProvider) {
    let process = Arc::new(
        broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
    );
    let stream = create(
        &process,
        create_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, stream, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    provider.return_next_status(
        SocketConnectionStatus::Connected,
        Some(SocketError::ConnectionReset),
    );
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));
    let query_session = Arc::clone(&process);
    let query = std::thread::spawn(move || get_name(&query_session, stream, false));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let take_session = Arc::clone(&process);
    let take = std::thread::spawn(move || take_error(&take_session, stream));
    std::thread::sleep(Duration::from_millis(100));
    assert!(!take.is_finished());
    release_tx.send(()).unwrap();
    assert!(query.join().unwrap().is_ok());
    assert_eq!(take.join().unwrap(), Ok(Some(SocketError::ConnectionReset)));
    process.close_object_reference(stream).unwrap();
    assert!(provider.state.status_responses.lock().unwrap().is_empty());

    let datagram = create(
        &process,
        create_udp_request(),
        Arc::new(TestReadinessSink::default()),
    )
    .unwrap();
    assert_eq!(
        connect(&process, datagram, loopback_address()),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    provider.return_next_status(
        SocketConnectionStatus::Connected,
        Some(SocketError::ConnectionRefused),
    );
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *provider.state.status_block.lock().unwrap() = Some((started_tx, release_rx));
    let query_session = Arc::clone(&process);
    let query = std::thread::spawn(move || get_name(&query_session, datagram, false));
    started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let send_session = Arc::clone(&process);
    let send =
        std::thread::spawn(move || send_to(&send_session, datagram, &[1], SendFlags::NONE, None));
    std::thread::sleep(Duration::from_millis(100));
    assert!(!send.is_finished());
    release_tx.send(()).unwrap();
    assert!(query.join().unwrap().is_ok());
    assert_eq!(
        send.join().unwrap(),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );

    // A query that would take the transport's error waits for a datagram
    // transfer that found the queue empty, which the transport may fail with
    // that error.
    for receive in [false, true] {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *provider.state.transfer_block.lock().unwrap() = Some((started_tx, release_rx));
        let transfer_session = Arc::clone(&process);
        let transfer = std::thread::spawn(move || {
            if receive {
                receive_data_from(&transfer_session, datagram, 2, ReceiveFromFlags::NONE)
                    .map(|outcome| matches!(outcome, SocketOutcome::Completed(_)))
            } else {
                send_to(&transfer_session, datagram, &[1], SendFlags::NONE, None)
                    .map(|outcome| outcome == SocketOutcome::Completed(1))
            }
        });
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let query_session = Arc::clone(&process);
        let query = std::thread::spawn(move || get_name(&query_session, datagram, false));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!query.is_finished());
        release_tx.send(()).unwrap();
        assert_eq!(transfer.join().unwrap(), Ok(true));
        assert!(query.join().unwrap().is_ok());
    }
    process.close_object_reference(datagram).unwrap();
    assert!(provider.state.status_responses.lock().unwrap().is_empty());
}

const fn create_request() -> CreateSocketRequest {
    CreateSocketRequest {
        address_family: AddressFamily::Ipv4,
        socket_type: SocketType::Stream,
        protocol: IpProtocol::Tcp,
        flags: FileOpenFlags::NONE,
    }
}

const fn create_udp_request() -> CreateSocketRequest {
    CreateSocketRequest {
        address_family: AddressFamily::Ipv4,
        socket_type: SocketType::Datagram,
        protocol: IpProtocol::Udp,
        flags: FileOpenFlags::NONE,
    }
}

const fn loopback_address() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)
}
