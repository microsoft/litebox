// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Tests of host addressing, where each guest TCP or UDP socket uses the host's own addresses and
//! ports.
//!
//! They cover binds, listens, accepts, and connects; how in-memory connections and connections
//! through the host share ports and pairs of addresses; and when those ports and pairs are
//! released. For UDP, they cover which datagrams stay in memory, which go through the host, and
//! which host senders a socket admits. Tests that change the host's addresses, routes, or settings
//! run in a network namespace of their own.

use super::*;
use crate::publish::parse_ipv4_cidr;
use litebox_broker_core::socket::AcceptedBrokerSocket;
use std::net::TcpStream;

/// A guest process whose provider uses host addressing.
struct Guest {
    provider: Arc<UserlandSocketProvider>,
    process: Arc<BrokerProcess>,
    readiness: Arc<TestReadinessSink>,
    publications: Receiver<(ObjectHandle, ReadinessFlags)>,
}

/// Starts a guest whose TCP listeners admit host clients from the networks in `tcp_sources`.
/// `policy` authorizes the guest's connects.
fn guest(tcp_sources: &[&str], policy: &SocketPolicy) -> Guest {
    let publishing = Publishing {
        tcp_sources: networks(tcp_sources),
        ..Publishing::default()
    };
    guest_publishing(publishing, policy)
}

/// Starts a guest whose UDP sockets admit host senders from the networks in `udp_sources`.
/// `policy` authorizes the guest's connects and sends.
fn udp_guest(udp_sources: &[&str], policy: &SocketPolicy) -> Guest {
    let publishing = Publishing {
        udp_sources: networks(udp_sources),
        ..Publishing::default()
    };
    guest_publishing(publishing, policy)
}

fn networks(networks: &[&str]) -> Vec<Ipv4Cidr> {
    networks
        .iter()
        .map(|network| parse_ipv4_cidr(network).unwrap())
        .collect()
}

fn guest_publishing(publishing: Publishing, policy: &SocketPolicy) -> Guest {
    let provider = Arc::new(
        UserlandSocketProvider::with_addressing(8, 8, SocketAddressing::Host, publishing).unwrap(),
    );
    let broker = test_broker_core(
        PolicyEngine::with_unauthenticated_rights(ObjectRights::all()).with_socket_policy(*policy),
        BrokerCoreLimits::new_with_all_limits(16, 0, 8, 8),
        provider.clone(),
    )
    .unwrap();
    let (published, publications) = channel();
    let (retired, _) = channel();
    Guest {
        provider,
        process: broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
        readiness: Arc::new(TestReadinessSink { published, retired }),
        publications,
    }
}

/// A policy whose rules let the guest connect through the host to `destinations`.
fn permitting(destinations: &[SocketAddrV4]) -> SocketPolicy {
    SocketPolicy::guest_network()
        .with_tcp_destination_rules(&rules_for(destinations))
        .unwrap()
}

/// A policy whose rules let the guest send datagrams through the host to `destinations`.
fn permitting_udp(destinations: &[SocketAddrV4]) -> SocketPolicy {
    SocketPolicy::guest_network()
        .with_udp_destination_rules(&rules_for(destinations))
        .unwrap()
}

fn rules_for(destinations: &[SocketAddrV4]) -> Vec<DestinationRule> {
    destinations
        .iter()
        .map(|destination| {
            let network = Ipv4Cidr::new(Ipv4Address(destination.ip().octets()), 32).unwrap();
            let port = Port(destination.port());
            DestinationRule::new(
                CallerCredential::Unauthenticated,
                network,
                DestinationPortRange::new(port, port).unwrap(),
            )
        })
        .collect()
}

impl Guest {
    fn socket(&self) -> ObjectHandle {
        create_socket(&self.process, self.readiness.clone())
    }

    fn udp_socket(&self) -> ObjectHandle {
        create_udp_socket(&self.process, self.readiness.clone())
    }

    /// Sets `socket`'s SO_REUSEADDR option.
    fn reuse_address(&self, socket: ObjectHandle) {
        let reuse = SocketOptionValue::ReuseAddress(true);
        litebox_broker_core::socket::set_option(&self.process, socket, reuse).unwrap();
    }

    /// A new socket with the SO_REUSEADDR option.
    fn reusing_socket(&self) -> ObjectHandle {
        let socket = self.socket();
        self.reuse_address(socket);
        socket
    }

    fn bind(&self, socket: ObjectHandle, address: SocketAddrV4) -> SocketOutcome<SocketAddrV4> {
        litebox_broker_core::socket::bind(&self.process, socket, address).unwrap()
    }

    /// A new SO_REUSEADDR socket bound at `address`. Other sockets that set SO_REUSEADDR may bind
    /// there too.
    fn reusing_socket_at(&self, address: SocketAddrV4) -> ObjectHandle {
        let socket = self.reusing_socket();
        let bound = self.bind(socket, address);
        assert_eq!(bound, SocketOutcome::Completed(address));
        socket
    }

    fn close(&self, socket: ObjectHandle) {
        self.process.close_object_reference(socket).unwrap();
    }

    fn shutdown(&self, socket: ObjectHandle, mode: ShutdownMode) -> SocketOutcome<()> {
        litebox_broker_core::socket::shutdown(&self.process, socket, mode).unwrap()
    }

    /// Closes `socket` abortively.
    fn abort(&self, socket: ObjectHandle) {
        let shutdown = self.shutdown(socket, ShutdownMode::Abort);
        assert_eq!(shutdown, SocketOutcome::Completed(()));
        self.close(socket);
    }

    fn listen(&self, socket: ObjectHandle) -> SocketOutcome<SocketAddrV4> {
        litebox_broker_core::socket::listen(&self.process, socket, 4).unwrap()
    }

    /// Listens on a new socket without binding it first, and returns the socket and the address
    /// it listens at.
    fn unbound_listener(&self) -> (ObjectHandle, SocketAddrV4) {
        let listener = self.socket();
        let listening = self.listen(listener);
        let SocketOutcome::Completed(address) = listening else {
            panic!("the listen failed: {listening:?}");
        };
        (listener, address)
    }

    fn connect(
        &self,
        socket: ObjectHandle,
        destination: SocketAddrV4,
    ) -> SocketOutcome<SocketConnectionStatus> {
        litebox_broker_core::socket::connect(&self.process, socket, destination).unwrap()
    }

    /// Connects `count` new sockets to `destination`, and returns their local addresses.
    fn connect_sockets(&self, destination: SocketAddrV4, count: usize) -> Vec<SocketAddrV4> {
        (0..count)
            .map(|_| {
                let connector = self.socket();
                assert_eq!(
                    self.connect(connector, destination),
                    SocketOutcome::Completed(SocketConnectionStatus::Connected)
                );
                self.name(connector, false).unwrap()
            })
            .collect()
    }

    /// Accepts a connection on `listener`, waiting for one.
    fn accept(&self, listener: ObjectHandle) -> AcceptedBrokerSocket {
        self.wait(listener);
        let (flags, readiness) = (FileOpenFlags::NONE, self.readiness.clone());
        match litebox_broker_core::socket::accept(&self.process, listener, flags, readiness) {
            Ok(SocketOutcome::Completed(accepted)) => accepted,
            Ok(SocketOutcome::Failed(error)) => panic!("the accept failed: {error:?}"),
            Err(error) => panic!("the accept failed: {error:?}"),
        }
    }

    fn wait(&self, socket: ObjectHandle) {
        let read = ReadinessFlags::READ;
        wait_until_ready(&self.process, &self.publications, socket, read);
    }

    fn name(&self, socket: ObjectHandle, peer: bool) -> Option<SocketAddrV4> {
        litebox_broker_core::socket::get_name(&self.process, socket, peer).unwrap()
    }

    /// Sends a datagram from `socket` to `destination`, or to its peer if `None`.
    fn send(
        &self,
        socket: ObjectHandle,
        data: &[u8],
        destination: Option<SocketAddrV4>,
    ) -> SocketOutcome<usize> {
        send_datagram(&self.process, socket, data, SendFlags::NONE, destination).unwrap()
    }

    /// Receives a datagram on `socket`, waiting for one, and returns it with its source.
    fn receive(&self, socket: ObjectHandle) -> (Vec<u8>, SocketAddrV4) {
        let mut data = [0; 64];
        loop {
            match receive_datagram_into(&self.process, socket, &mut data, ReceiveFromFlags::NONE) {
                Ok(SocketOutcome::Completed(received)) => {
                    return (data[..received.received].to_vec(), received.source_address);
                }
                Err(BrokerError::WouldBlock) => self.wait(socket),
                received => panic!("the receive failed: {received:?}"),
            }
        }
    }

    /// Whether `socket` has a datagram to receive.
    fn readable(&self, socket: ObjectHandle) -> bool {
        self.process
            .check_readiness(socket)
            .unwrap()
            .contains(ReadinessFlags::READ)
    }

    /// Peeks at one window of `socket`'s data: the request at `offset` of a peek that spans two
    /// windows of [`MAX_SOCKET_TRANSFER_SIZE`] bytes.
    fn peek_window(&self, socket: ObjectHandle, offset: u32) -> PlatformStreamReceive {
        let mut data = vec![0; MAX_SOCKET_TRANSFER_SIZE as usize];
        let (flags, length) = (ReceiveFlags::PEEK, 2 * MAX_SOCKET_TRANSFER_SIZE);
        match receive_into(&self.process, socket, &mut data, flags, offset, length) {
            Ok(SocketOutcome::Completed(received)) => received,
            peeked => panic!("the peek failed: {peeked:?}"),
        }
    }

    /// Connects a host client to a new guest listener through the host, and accepts the
    /// connection.
    ///
    /// Guest sockets may share the client's port, so the returned `connector` can bind at the
    /// client's address.
    fn accept_host_client(&self) -> HostClientConnection {
        let (listener, address) = self.unbound_listener();
        let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
        // Bind before connecting. A connect alone could pick a port that another host connection,
        // to a different peer, already uses. A bind does not.
        let client = host_client(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), destination);
        let source = socket_address_v4(client.local_addr().unwrap());
        let accepted = self.accept(listener).handle;
        let accepted_id = *self.provider.core.socket_ids().last().unwrap();
        HostClientConnection {
            client,
            destination,
            listener,
            accepted,
            accepted_id,
            connector: self.reusing_socket_at(source),
        }
    }
}

/// A host client bound at `source` and connected to `destination`.
///
/// The client sets SO_REUSEADDR, so guest sockets that set it may share the client's port.
fn host_client(source: SocketAddrV4, destination: SocketAddrV4) -> TcpStream {
    let client = host_tcp_socket();
    rustix::net::sockopt::set_socket_reuseaddr(&client, true).unwrap();
    rustix::net::bind(&client, &source).unwrap();
    rustix::net::connect(&client, &destination).unwrap();
    TcpStream::from(client)
}

/// A guest's connection through the host from a host client.
struct HostClientConnection {
    client: TcpStream,
    /// The address the client connected to.
    destination: SocketAddrV4,
    /// The guest's listener at `destination`.
    listener: ObjectHandle,
    accepted: ObjectHandle,
    /// The provider's id of `accepted`.
    accepted_id: u64,
    /// A guest socket bound at the client's address. Its in-memory connect to `destination` would
    /// use this connection's pair of addresses, so it fails while the connection holds the pair.
    connector: ObjectHandle,
}

/// A hold on a guest's event thread. The thread stops just before it next waits for host events,
/// and stays there until the hold is released or dropped.
///
/// While the thread is held, the provider applies no host events.
struct HeldEventThread {
    hook: Arc<TestHook>,
    release: Sender<()>,
}

impl HeldEventThread {
    /// Holds `guest`'s event thread after it handles an event that this posts for the guest's
    /// newest socket.
    ///
    /// That socket must ignore the event, as an unconnected socket does.
    fn hold(guest: &Guest) -> Self {
        let hook = TestHook::install(&guest.provider);
        let trigger = *guest.provider.core.socket_ids().last().unwrap();
        let triggered = AtomicBool::new(false);
        let (held, holding) = channel();
        let (release, released) = channel::<()>();
        let gate = Mutex::new(Some((held, released)));
        hook.act(move |_, _, point| match point {
            HookPoint::Received(token) if token == trigger => {
                triggered.store(true, Ordering::Relaxed);
            }
            HookPoint::Waiting if triggered.load(Ordering::Relaxed) => {
                if let Some((held, released)) = gate.lock().unwrap().take() {
                    held.send(()).unwrap();
                    let _ = released.recv_timeout(TEST_TIMEOUT);
                }
            }
            _ => {}
        });
        guest.provider.core.posted.post(trigger);
        holding.recv_timeout(TEST_TIMEOUT).unwrap();
        Self { hook, release }
    }

    /// Lets the event thread apply host events again.
    fn release(&self) {
        self.release
            .send(())
            .expect("the event thread waited no longer");
    }
}

impl Drop for HeldEventThread {
    fn drop(&mut self) {
        self.hook.stop();
    }
}

#[test]
fn host_addressing_publishes_nothing_but_admits_tcp_and_udp_sources() {
    let refused = |publishing| {
        UserlandSocketProvider::with_addressing(8, 8, SocketAddressing::Host, publishing)
            .err()
            .map(|error| error.kind())
    };
    let source = || vec![parse_ipv4_cidr("10.0.0.0/8").unwrap()];
    for publishing in [
        Publishing {
            rules: vec!["8080:80".parse().unwrap()],
            ..Publishing::default()
        },
        Publishing {
            listener_ip: Some(Ipv4Addr::LOCALHOST),
            ..Publishing::default()
        },
    ] {
        assert_eq!(refused(publishing), Some(std::io::ErrorKind::InvalidInput));
    }
    let sources_only = Publishing {
        tcp_sources: source(),
        udp_sources: source(),
        ..Publishing::default()
    };
    assert_eq!(refused(sources_only), None);
}

#[test]
fn a_host_addressed_bind_is_the_host_s() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let socket = guest.socket();
    for address in ["224.0.0.1:0", "255.255.255.255:0"] {
        assert_eq!(
            guest.bind(socket, address.parse().unwrap()),
            SocketOutcome::Failed(SocketError::AddressNotAvailable)
        );
    }
    let SocketOutcome::Completed(bound) = guest.bind(socket, "0.0.0.0:0".parse().unwrap()) else {
        panic!("the bind failed");
    };
    assert_ne!(bound.port(), 0);
    assert_eq!(guest.name(socket, false), Some(bound));
    // The guest's host socket holds the port, so a host listener cannot bind it.
    assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, bound.port())).is_err());
    // A bind at a port that a host socket holds fails. The guest can retry it once the port is
    // free.
    let taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let taken_address = socket_address_v4(taken.local_addr().unwrap());
    let socket = guest.socket();
    assert_eq!(
        guest.bind(socket, taken_address),
        SocketOutcome::Failed(SocketError::AddressInUse)
    );
    drop(taken);
    let bound = guest.bind(socket, taken_address);
    assert_eq!(bound, SocketOutcome::Completed(taken_address));
}

#[test]
fn a_host_addressed_listener_accepts_admitted_host_clients_at_their_real_addresses() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    // A listen without a bind binds the wildcard address.
    let (listener, address) = guest.unbound_listener();
    assert_eq!(*address.ip(), Ipv4Addr::UNSPECIFIED);
    assert_ne!(address.port(), 0);
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, address.port())).unwrap();
    let accepted = guest.accept(listener);
    assert_eq!(
        (accepted.local_address, accepted.remote_address),
        (
            socket_address_v4(client.peer_addr().unwrap()),
            socket_address_v4(client.local_addr().unwrap()),
        )
    );
    let sent = send_bytes(&guest.process, accepted.handle, b"pong", SendFlags::NONE);
    assert_eq!(sent, Ok(SocketOutcome::Completed(4)));
    let mut answer = [0; 4];
    client.read_exact(&mut answer).unwrap();
    assert_eq!(&answer, b"pong");
}

#[test]
fn a_failed_host_addressed_listen_leaves_the_socket_bound_for_another() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let socket = guest.reusing_socket();
    let SocketOutcome::Completed(bound) = guest.bind(socket, "127.0.0.1:0".parse().unwrap()) else {
        panic!("the bind failed");
    };
    // A std `TcpListener` also sets SO_REUSEADDR, so it can bind at the guest's address.
    let host = TcpListener::bind(bound).unwrap();
    assert_eq!(
        guest.listen(socket),
        SocketOutcome::Failed(SocketError::AddressInUse)
    );
    drop(host);
    assert!(!host_can_bind(bound));
    let refused = TcpStream::connect(bound).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(guest.listen(socket), SocketOutcome::Completed(bound));
    let client = TcpStream::connect(bound).unwrap();
    let accepted = guest.accept(socket);
    assert_eq!(
        accepted.remote_address,
        socket_address_v4(client.local_addr().unwrap())
    );
}

#[test]
fn a_host_addressed_listener_resets_host_clients_it_does_not_admit() {
    let guest = guest(&["192.0.2.0/24"], &SocketPolicy::guest_network());
    let (listener, address) = guest.unbound_listener();
    let client = TcpStream::connect((Ipv4Addr::LOCALHOST, address.port())).unwrap();
    guest.wait(listener);
    let (flags, readiness) = (FileOpenFlags::NONE, guest.readiness.clone());
    let accepted = litebox_broker_core::socket::accept(&guest.process, listener, flags, readiness);
    assert_eq!(accepted.err(), Some(BrokerError::WouldBlock));
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    let reset = { &client }.read(&mut [0]).unwrap_err();
    assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);
}

/// While guest connections and host clients both wait, accepts alternate between them. So guests
/// that keep connecting cannot starve host clients.
#[test]
fn a_listener_alternates_between_guest_connections_and_host_clients() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let (listener, address) = guest.unbound_listener();
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let clients = [(); 2].map(|()| TcpStream::connect(destination).unwrap());
    // No guest has connected yet, so READ means the host clients wait.
    guest.wait(listener);
    let connectors = guest.connect_sockets(destination, 2);
    let accepted: Vec<_> = (0..4)
        .map(|_| guest.accept(listener).remote_address)
        .collect();
    let mut hosts = clients.map(|client| socket_address_v4(client.local_addr().unwrap()));
    assert_eq!([accepted[0], accepted[2]], connectors[..]);
    // The host may hand over its clients in any order.
    let mut accepted_hosts = [accepted[1], accepted[3]];
    accepted_hosts.sort_unstable();
    hosts.sort_unstable();
    assert_eq!(accepted_hosts, hosts);
}

/// At the socket quota, a host client cannot be accepted, but a queued guest connection, which
/// already counts against the quota, can. So an accept whose turn goes to the host client takes
/// the queued connection instead.
#[test]
fn a_listener_at_the_socket_quota_accepts_its_queued_guest_connections() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let (listener, address) = guest.unbound_listener();
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let _client = TcpStream::connect(destination).unwrap();
    guest.wait(listener);
    // The listener, an idle socket, and three connectors with their queued connections fill the
    // provider's quota of eight.
    let _idle = guest.socket();
    let connectors = guest.connect_sockets(destination, 3);
    let accepted: Vec<_> = (0..3)
        .map(|_| guest.accept(listener).remote_address)
        .collect();
    assert_eq!(accepted, connectors);
}

/// Out of descriptors, the broker cannot accept a host client, but it can accept a queued guest
/// connection, which needs none. So an accept whose turn goes to the host client takes the queued
/// connection instead. Once none is queued, the accept reports the shortage, and the host client
/// waits for a later accept.
#[test]
fn a_listener_out_of_descriptors_accepts_its_queued_guest_connections() {
    use std::os::fd::AsRawFd as _;

    struct RestoreLimit(libc::rlimit);
    impl Drop for RestoreLimit {
        fn drop(&mut self) {
            // SAFETY: This is the test process's original, valid limit.
            assert_eq!(
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const self.0) },
                0
            );
        }
    }

    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let (listener, address) = guest.unbound_listener();
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let client = TcpStream::connect(destination).unwrap();
    guest.wait(listener);
    let connectors = guest.connect_sockets(destination, 2);
    // A descriptor limit at the lowest free descriptor leaves no room for another.
    let lowest_free =
        libc::rlim_t::try_from(std::fs::File::open("/dev/null").unwrap().as_raw_fd()).unwrap();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is valid for the call to fill.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) },
        0
    );
    let restore = RestoreLimit(limit);
    let exhausted = libc::rlimit {
        rlim_cur: lowest_free,
        ..limit
    };
    // SAFETY: The limit is valid, and nextest runs this test in its own process, which opens
    // nothing else meanwhile.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const exhausted) },
        0
    );
    let accepted: Vec<_> = (0..2)
        .map(|_| guest.accept(listener).remote_address)
        .collect();
    let (flags, readiness) = (FileOpenFlags::NONE, guest.readiness.clone());
    let short = litebox_broker_core::socket::accept(&guest.process, listener, flags, readiness);
    drop(restore);
    assert_eq!(accepted, connectors);
    assert_eq!(short.err(), Some(BrokerError::ResourceExhausted));
    assert_eq!(
        guest.accept(listener).remote_address,
        socket_address_v4(client.local_addr().unwrap())
    );
}

#[test]
fn guest_connections_to_guest_listeners_stay_in_memory_and_hold_their_ports() {
    // No rule permits a connect through the host, and the listener admits no host clients. So
    // the connect can only succeed in memory.
    let guest = guest(&[], &SocketPolicy::guest_network());
    let (listener, address) = guest.unbound_listener();
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let connector = guest.socket();
    assert_eq!(
        guest.connect(connector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    let source = guest.name(connector, false).unwrap();
    assert_eq!(*source.ip(), Ipv4Addr::LOCALHOST);
    assert_eq!(guest.name(connector, true), Some(destination));
    let accepted = guest.accept(listener);
    assert_eq!(
        (accepted.local_address, accepted.remote_address),
        (destination, source)
    );
    let sent = send_bytes(&guest.process, connector, b"ping", SendFlags::NONE);
    assert_eq!(sent, Ok(SocketOutcome::Completed(4)));
    let mut buffer = [0; 4];
    let received = receive_into(
        &guest.process,
        accepted.handle,
        &mut buffer,
        ReceiveFlags::NONE,
        0,
        0,
    );
    assert_eq!(
        received,
        Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(4)))
    );
    // The guest holds the connector's port until both ends of the connection close.
    let held = || !host_can_bind(source);
    guest.close(connector);
    assert!(held());
    guest.close(accepted.handle);
    wait_until(|| !held(), "the connector's port is released");
}

/// An unbound socket's in-memory connect holds its port only at its source address, as a host
/// connect's automatic bind does. A bind at that port on another of the host's addresses still
/// succeeds.
#[test]
fn an_unbound_in_memory_connect_holds_its_port_at_its_source_address_alone() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let (_listener, address) = guest.unbound_listener();
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let connector = guest.socket();
    assert_eq!(
        guest.connect(connector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    let source = guest.name(connector, false).unwrap();
    assert_eq!(*source.ip(), Ipv4Addr::LOCALHOST);
    let elsewhere = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), source.port());
    assert_eq!(
        guest.bind(guest.socket(), elsewhere),
        SocketOutcome::Completed(elsewhere)
    );
}

#[test]
fn guest_connections_sharing_a_port_need_distinct_destinations() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let (listener, address) = guest.unbound_listener();
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let first = guest.reusing_socket();
    let SocketOutcome::Completed(bound) = guest.bind(first, "127.0.0.1:0".parse().unwrap()) else {
        panic!("the bind failed");
    };
    let second = guest.reusing_socket();
    assert_eq!(guest.bind(second, bound), SocketOutcome::Completed(bound));
    let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    assert_eq!(guest.connect(first, destination), connected);
    // As on the host, only one connection may use a pair of addresses. A connect that finds the
    // pair taken fails, and the socket stays bound so that it can try again.
    assert_eq!(
        guest.connect(second, destination),
        SocketOutcome::Failed(SocketError::AddressNotAvailable)
    );
    guest.close(first);
    // The connection's end that still waits in the listener's queue holds the pair.
    assert_eq!(
        guest.connect(second, destination),
        SocketOutcome::Failed(SocketError::AddressNotAvailable)
    );
    let accepted = guest.accept(listener);
    guest.close(accepted.handle);
    assert_eq!(guest.connect(second, destination), connected);
    assert_eq!(guest.name(second, false), Some(bound));
}

/// A reset frees an in-memory connection's pair of addresses, as it does for a host connection.
/// This holds whichever end resets, even while the other end stays open.
#[test]
fn a_reset_ends_an_in_memory_connection_s_pair_of_addresses() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let (listener, address) = guest.unbound_listener();
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let first = guest.reusing_socket();
    let SocketOutcome::Completed(source) = guest.bind(first, "127.0.0.1:0".parse().unwrap()) else {
        panic!("the bind failed");
    };
    let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    assert_eq!(guest.connect(first, destination), connected);
    guest.abort(guest.accept(listener).handle);
    let second = guest.reusing_socket_at(source);
    assert_eq!(guest.connect(second, destination), connected);
    let _accepted = guest.accept(listener);
    guest.abort(second);
    let third = guest.reusing_socket_at(source);
    assert_eq!(guest.connect(third, destination), connected);
}

/// Closing a listener resets the connections still waiting in its queue. That frees their pairs
/// of addresses, even though their connectors stay open.
#[test]
fn a_closed_listener_s_reset_ends_its_queued_connections_pairs_of_addresses() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let listen = |listener| {
        let listening = guest.listen(listener);
        assert!(matches!(listening, SocketOutcome::Completed(_)));
    };
    let listener = guest.reusing_socket();
    let SocketOutcome::Completed(destination) =
        guest.bind(listener, "127.0.0.1:0".parse().unwrap())
    else {
        panic!("the bind failed");
    };
    listen(listener);
    let connector = guest.reusing_socket();
    let SocketOutcome::Completed(source) = guest.bind(connector, "127.0.0.1:0".parse().unwrap())
    else {
        panic!("the bind failed");
    };
    let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    assert_eq!(guest.connect(connector, destination), connected);
    guest.close(listener);
    listen(guest.reusing_socket_at(destination));
    let next = guest.reusing_socket_at(source);
    assert_eq!(guest.connect(next, destination), connected);
    assert_eq!(
        litebox_broker_core::socket::take_error(&guest.process, connector),
        Ok(Some(SocketError::ConnectionReset))
    );
}

#[test]
fn host_addressed_connects_elsewhere_need_a_rule() {
    let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let host_address = socket_address_v4(host.local_addr().unwrap());
    let guest = guest(&[], &permitting(&[host_address]));
    // Without a rule, a connect to another host is denied. A connect to a port of this host is
    // refused and never reaches a host service there. A denied connect leaves the socket as it
    // was.
    let connector = guest.socket();
    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), host_address.port());
    assert_eq!(
        guest.connect(connector, remote),
        SocketOutcome::Failed(SocketError::PolicyDenied)
    );
    assert_eq!(guest.name(connector, false), None);
    let SocketOutcome::Completed(source) = guest.bind(connector, "127.0.0.1:0".parse().unwrap())
    else {
        panic!("a denied connect kept its automatic bind");
    };
    assert_eq!(
        guest.connect(connector, remote),
        SocketOutcome::Failed(SocketError::PolicyDenied)
    );
    assert_eq!(guest.name(connector, false), Some(source));
    let unpermitted = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    unpermitted.set_nonblocking(true).unwrap();
    let unserved = socket_address_v4(unpermitted.local_addr().unwrap());
    assert_eq!(
        guest.connect(guest.socket(), unserved),
        SocketOutcome::Failed(SocketError::ConnectionRefused)
    );
    assert_eq!(
        unpermitted.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    // With a rule, the guest connects through its own host socket, from the address it bound.
    assert!(matches!(
        guest.connect(connector, host_address),
        SocketOutcome::Completed(
            SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
        )
    ));
    wait_until_connected(&guest.process, connector, &guest.publications);
    let (_server, client) = host.accept().unwrap();
    assert_eq!(socket_address_v4(client), source);
    assert_eq!(
        guest.name(connector, false),
        Some(socket_address_v4(client))
    );
}

#[test]
fn a_failed_host_addressed_connect_leaves_the_host_s_port_free() {
    let path = "socket::tests::host_addressing::a_failed_host_addressed_connect_leaves_the_host_s_port_free";
    in_network_namespace(path, || {
        ip("link set lo up");
        std::fs::write("/proc/sys/net/ipv4/ip_local_port_range", "48000 48000").unwrap();
        let unroutable = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 80);
        let guest = guest(&[], &permitting(&[unroutable]));
        // The host has a single ephemeral port. None of these failed connects leaves it bound,
        // whether the provider refuses the connect, a full in-memory listener refuses it, or its
        // host socket fails.
        let unserved = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80);
        assert_eq!(
            guest.connect(guest.socket(), unserved),
            SocketOutcome::Failed(SocketError::ConnectionRefused)
        );
        let listener = guest.socket();
        assert!(matches!(
            guest.bind(listener, "127.0.0.1:5000".parse().unwrap()),
            SocketOutcome::Completed(_)
        ));
        let listening = litebox_broker_core::socket::listen(&guest.process, listener, 1);
        assert!(matches!(listening, Ok(SocketOutcome::Completed(_))));
        let queued = guest.socket();
        assert!(matches!(
            guest.bind(queued, "127.0.0.1:5001".parse().unwrap()),
            SocketOutcome::Completed(_)
        ));
        let served = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5000);
        assert_eq!(
            guest.connect(queued, served),
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        );
        assert_eq!(
            guest.connect(guest.socket(), served),
            SocketOutcome::Failed(SocketError::ConnectionRefused)
        );
        let connector = guest.socket();
        assert_eq!(
            guest.connect(connector, unroutable),
            SocketOutcome::Failed(SocketError::NetworkUnreachable)
        );
        // As on Linux, the socket can retry the connect. A prohibit route makes the retry fail,
        // which the guest sees as a policy denial. With the route gone, it fails as unreachable
        // again.
        ip("route add prohibit 192.0.2.0/24");
        assert_eq!(
            guest.connect(connector, unroutable),
            SocketOutcome::Failed(SocketError::PolicyDenied)
        );
        ip("route del prohibit 192.0.2.0/24");
        assert_eq!(
            guest.connect(connector, unroutable),
            SocketOutcome::Failed(SocketError::NetworkUnreachable)
        );
        assert_eq!(guest.unbound_listener().1.port(), 48000);
    });
}

#[test]
fn a_refused_host_addressed_connect_releases_a_port_the_host_chose() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let connector = guest.socket();
    let SocketOutcome::Completed(source) = guest.bind(connector, "127.0.0.1:0".parse().unwrap())
    else {
        panic!("the bind failed");
    };
    let unserved = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80);
    assert_eq!(
        guest.connect(connector, unserved),
        SocketOutcome::Failed(SocketError::ConnectionRefused)
    );
    // As on Linux, the socket still reports its bound address, though it released the port.
    assert_eq!(guest.name(connector, false), Some(source));
    wait_until(|| host_can_bind(source), "the socket's port is released");
}

/// A connect that fails only after the connect call returns releases the port the host chose,
/// whether the host chose it at the bind or at the connect.
///
/// The test runs in a network namespace of its own. A port the host picks for a connect may also
/// be in use by another host connection, to a different peer. A bind at that port would then fail
/// even though the guest released it.
#[test]
fn a_host_addressed_connect_that_fails_later_releases_a_port_the_host_chose() {
    let path = "socket::tests::host_addressing::a_host_addressed_connect_that_fails_later_releases_a_port_the_host_chose";
    in_network_namespace(path, || {
        ip("link set lo up");
        let (_refusing, destination) = dev_test_support::net::refusing_tcp_address();
        let guest = guest(&[], &permitting(&[destination]));
        let bound = guest.socket();
        let SocketOutcome::Completed(bound_at) = guest.bind(bound, "127.0.0.1:0".parse().unwrap())
        else {
            panic!("the bind failed");
        };
        for (connector, named) in [(guest.socket(), None), (bound, Some(bound_at))] {
            // A loopback host reports the refusal only after its connect returns.
            assert_eq!(
                guest.connect(connector, destination),
                SocketOutcome::Completed(SocketConnectionStatus::Connecting)
            );
            let error = ReadinessFlags::ERROR;
            wait_until_ready(&guest.process, &guest.publications, connector, error);
            assert_eq!(
                litebox_broker_core::socket::status(&guest.process, connector)
                    .unwrap()
                    .status,
                SocketConnectionStatus::Failed(SocketError::ConnectionRefused)
            );
            // As on Linux, the socket still reports its bound address, though it released the
            // port.
            let source = guest.name(connector, false).unwrap();
            assert_eq!(*source.ip(), Ipv4Addr::LOCALHOST);
            assert_ne!(source.port(), 0);
            assert!(named.is_none_or(|named| named == source));
            wait_until(|| host_can_bind(source), "the socket's port is released");
        }
    });
}

/// A socket bound at a port the guest chose keeps the port after its connect fails, as on Linux.
/// It releases the port when it closes.
#[test]
fn a_host_addressed_connect_that_fails_later_keeps_a_port_the_guest_named() {
    let (_refusing, destination) = dev_test_support::net::refusing_tcp_address();
    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let source = socket_address_v4(free.local_addr().unwrap());
    drop(free);
    let guest = guest(&[], &permitting(&[destination]));
    let connector = guest.socket();
    assert_eq!(
        guest.bind(connector, source),
        SocketOutcome::Completed(source)
    );
    assert_eq!(
        guest.connect(connector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connecting)
    );
    let error = ReadinessFlags::ERROR;
    wait_until_ready(&guest.process, &guest.publications, connector, error);
    assert_eq!(
        litebox_broker_core::socket::status(&guest.process, connector)
            .unwrap()
            .status,
        SocketConnectionStatus::Failed(SocketError::ConnectionRefused)
    );
    assert_eq!(guest.name(connector, false), Some(source));
    assert!(!host_can_bind(source));
    guest.close(connector);
    wait_until(|| host_can_bind(source), "the socket's port is released");
}

/// A connection through the host that its peer resets releases the port the host chose for the
/// connect, even though the guest's socket stays open.
///
/// Runs in a network namespace of its own, for the reason given at
/// [`a_host_addressed_connect_that_fails_later_releases_a_port_the_host_chose`].
#[test]
fn a_host_addressed_connection_that_ends_releases_a_port_the_host_chose() {
    let path = "socket::tests::host_addressing::a_host_addressed_connection_that_ends_releases_a_port_the_host_chose";
    in_network_namespace(path, || {
        ip("link set lo up");
        let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let destination = socket_address_v4(host.local_addr().unwrap());
        let guest = guest(&[], &permitting(&[destination]));
        let connector = guest.socket();
        assert!(matches!(
            guest.connect(connector, destination),
            SocketOutcome::Completed(
                SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
            )
        ));
        wait_until_connected(&guest.process, connector, &guest.publications);
        let (server, client) = host.accept().unwrap();
        let source = socket_address_v4(client);
        assert_eq!(guest.name(connector, false), Some(source));
        // A reset ends the connection while the guest's socket stays open.
        rustix::net::sockopt::set_socket_linger(&server, Some(Duration::ZERO)).unwrap();
        drop(server);
        wait_until(
            || host_can_bind(source),
            "the connection's port is released",
        );
    });
}

/// When its peer resets a connection through the host, the connection frees its pair of addresses
/// at once, as a host connection does. This happens before the guest looks at its socket, and the
/// socket still reports the reset afterward.
#[test]
fn a_reset_host_addressed_connection_frees_its_pair_of_addresses() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let connection = guest.accept_host_client();
    let (accepted, connector) = (connection.accepted, connection.connector);
    assert_eq!(
        guest.connect(connector, connection.destination),
        SocketOutcome::Failed(SocketError::AddressNotAvailable)
    );
    rustix::net::sockopt::set_socket_linger(&connection.client, Some(Duration::ZERO)).unwrap();
    drop(connection.client);
    // Wait for the publication. Checking the socket's readiness would take its error.
    let error = ReadinessFlags::ERROR;
    wait_for_readiness_publication(&guest.publications, accepted, error);
    assert_eq!(
        guest.connect(connector, connection.destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    assert_eq!(
        litebox_broker_core::socket::take_error(&guest.process, accepted),
        Ok(Some(SocketError::ConnectionReset))
    );
}

/// A connection through the host that has closed both ways frees its pair of addresses for an
/// in-memory connect, even though the guest keeps its socket open.
#[test]
fn a_host_addressed_connection_closed_both_ways_frees_its_pair_of_addresses() {
    use std::io::Read as _;

    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let mut connection = guest.accept_host_client();
    let (accepted, connector) = (connection.accepted, connection.connector);
    assert_eq!(
        guest.shutdown(accepted, ShutdownMode::Write),
        SocketOutcome::Completed(())
    );
    assert_eq!(connection.client.read(&mut [0]).unwrap(), 0);
    // A connection closed one way still holds its pair.
    assert_eq!(
        guest.connect(connector, connection.destination),
        SocketOutcome::Failed(SocketError::AddressNotAvailable)
    );
    drop(connection.client);
    // The guest's host socket hangs up once the connection has closed both ways.
    let hangup = ReadinessFlags::HANGUP;
    wait_for_readiness_publication(&guest.publications, accepted, hangup);
    assert_eq!(
        guest.connect(connector, connection.destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
}

/// A connection through the host that has closed both ways frees its pair of addresses when the
/// provider applies an event that reports only its read side closed.
///
/// The host can poll such an event before the connection closes both ways. The guest sees it as a
/// hang-up.
#[test]
fn a_host_addressed_connection_seen_closed_one_way_after_it_closed_both_ways_frees_its_pair_of_addresses()
 {
    end_a_host_addressed_connection_unseen(|guest, connection| {
        let events = SocketEvents::READABLE | SocketEvents::READ_CLOSED;
        guest
            .provider
            .core
            .apply_tcp_events(connection.accepted_id, events);
    });
}

/// A connection through the host that closed both ways frees its pair of addresses when a
/// shutdown finds it closed.
#[test]
fn a_host_addressed_connection_a_shutdown_finds_closed_frees_its_pair_of_addresses() {
    end_a_host_addressed_connection_unseen(|guest, connection| {
        let read = ShutdownMode::Read;
        assert_eq!(
            guest.shutdown(connection.accepted, read),
            SocketOutcome::Failed(SocketError::NotConnected)
        );
    });
}

/// Closes a connection through the host both ways, the guest's side first. The client closes its
/// side while the event thread is held, so the provider applies no host event for that close.
///
/// Then `see` shows the guest that the connection ended, and an in-memory connect at the
/// connection's pair of addresses must succeed.
fn end_a_host_addressed_connection_unseen(see: impl FnOnce(&Guest, &HostClientConnection)) {
    use std::io::Read as _;

    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let mut connection = guest.accept_host_client();
    assert_eq!(
        guest.shutdown(connection.accepted, ShutdownMode::Write),
        SocketOutcome::Completed(())
    );
    assert_eq!(connection.client.read(&mut [0]).unwrap(), 0);
    let events = HeldEventThread::hold(&guest);
    connection.client.shutdown(Shutdown::Write).unwrap();
    // When the guest's host socket acknowledges the client's end of stream, both sockets close.
    // Wait for the client's socket to close.
    wait_until(
        || rustix::net::getpeername(&connection.client) == Err(rustix::io::Errno::NOTCONN),
        "the connection closes",
    );
    see(&guest, &connection);
    assert_eq!(
        guest.connect(connection.connector, connection.destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    events.release();
}

/// A connection through the host that its peer closed one way frees its pair of addresses when
/// the guest shuts down writing, which ends the connection.
///
/// The event thread is held, so no host event reports the end. The peer is on the same host, so
/// it acknowledges the shutdown at once.
#[test]
fn a_host_addressed_connection_a_shutdown_ends_frees_its_pair_of_addresses() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let connection = guest.accept_host_client();
    connection.client.shutdown(Shutdown::Write).unwrap();
    let hangup = ReadinessFlags::HANGUP;
    wait_for_readiness_publication(&guest.publications, connection.accepted, hangup);
    let events = HeldEventThread::hold(&guest);
    let write = ShutdownMode::Write;
    assert_eq!(
        guest.shutdown(connection.accepted, write),
        SocketOutcome::Completed(())
    );
    assert_eq!(
        guest.connect(connection.connector, connection.destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    events.release();
}

/// A connection through the host that its peer closed one way and then reset frees its pair of
/// addresses when a peek past the data already peeked at finds the end of the stream.
#[test]
fn a_reset_host_addressed_connection_a_peek_finds_ended_frees_its_pair_of_addresses() {
    reset_a_host_addressed_connection_unseen(|guest, accepted| {
        let window = MAX_SOCKET_TRANSFER_SIZE;
        assert_eq!(
            guest.peek_window(accepted, window),
            PlatformStreamReceive::EndOfStream
        );
    });
}

/// A connection through the host that its peer closed one way and then reset frees its pair of
/// addresses when a shutdown finds its error.
#[test]
fn a_reset_host_addressed_connection_a_shutdown_finds_failed_frees_its_pair_of_addresses() {
    reset_a_host_addressed_connection_unseen(|guest, accepted| {
        let read = ShutdownMode::Read;
        assert_eq!(
            guest.shutdown(accepted, read),
            SocketOutcome::Failed(SocketError::NotConnected)
        );
    });
}

/// Resets a connection through the host unseen, then checks that its pair of addresses is free
/// once `see` shows the guest that the connection ended.
///
/// The host client sends one window of data and closes its side. The guest sees the hang-up and
/// peeks at that window. The client then resets the connection while the event thread is held, so
/// the provider applies no host event for the reset. After `see`, an in-memory connect at the
/// connection's pair of addresses must succeed.
fn reset_a_host_addressed_connection_unseen(see: impl FnOnce(&Guest, ObjectHandle)) {
    use std::io::Write as _;

    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let HostClientConnection {
        mut client,
        destination,
        accepted,
        accepted_id,
        connector,
        ..
    } = guest.accept_host_client();
    let window = MAX_SOCKET_TRANSFER_SIZE;
    client.write_all(&vec![0; window as usize]).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let hangup = ReadinessFlags::HANGUP;
    wait_for_readiness_publication(&guest.publications, accepted, hangup);
    assert_eq!(
        guest.peek_window(accepted, 0),
        PlatformStreamReceive::Received(window as usize)
    );
    let events = HeldEventThread::hold(&guest);
    rustix::net::sockopt::set_socket_linger(&client, Some(Duration::ZERO)).unwrap();
    drop(client);
    wait_until(
        || guest.provider.core.host_error_pending(accepted_id),
        "the reset arrives",
    );
    see(&guest, accepted);
    assert_eq!(
        guest.connect(connector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    events.release();
}

/// A connection through the host that its peer resets unseen frees its pair of addresses once a
/// second connection arrives at the pair and ends.
///
/// The second connection's arrival shows that the first ended on the host. The guest has yet to
/// see the first end.
#[test]
fn a_host_addressed_connection_at_the_pair_of_one_reset_unseen_frees_it_when_it_ends() {
    accept_at_the_pair_of_a_connection_reset_unseen(false);
}

/// As [`a_host_addressed_connection_at_the_pair_of_one_reset_unseen_frees_it_when_it_ends`], but
/// the second connection's peer resets it before the guest accepts it.
#[test]
fn a_host_addressed_connection_reset_before_its_accept_at_the_pair_of_one_reset_unseen_frees_it() {
    accept_at_the_pair_of_a_connection_reset_unseen(true);
}

/// Accepts a connection through the host, then holds the event thread while the peer resets it,
/// so the provider applies no host event for the reset.
///
/// A second host client then connects at the same pair of addresses. It resets its connection
/// after the guest accepts it, or before if `reset_first` is set. Once the guest sees the second
/// connection end, an in-memory connect at the pair must succeed.
fn accept_at_the_pair_of_a_connection_reset_unseen(reset_first: bool) {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let HostClientConnection {
        client,
        destination,
        listener,
        accepted_id,
        connector,
        ..
    } = guest.accept_host_client();
    let source = socket_address_v4(client.local_addr().unwrap());
    let events = HeldEventThread::hold(&guest);
    let reset = |client: TcpStream, accepted_id| {
        rustix::net::sockopt::set_socket_linger(&client, Some(Duration::ZERO)).unwrap();
        drop(client);
        wait_until(
            || guest.provider.core.host_error_pending(accepted_id),
            "the reset arrives",
        );
    };
    reset(client, accepted_id);
    let client = host_client(source, destination);
    let client = if reset_first {
        rustix::net::sockopt::set_socket_linger(&client, Some(Duration::ZERO)).unwrap();
        drop(client);
        wait_until(
            || !host_has_tcp_connection(destination, source),
            "the second reset arrives",
        );
        None
    } else {
        Some(client)
    };
    let mut accepted = None;
    wait_until(
        || {
            let (flags, readiness) = (FileOpenFlags::NONE, guest.readiness.clone());
            let accept = litebox_broker_core::socket::accept;
            if let Ok(SocketOutcome::Completed(socket)) =
                accept(&guest.process, listener, flags, readiness)
            {
                accepted = Some(socket.handle);
            }
            accepted.is_some()
        },
        "the second client is accepted",
    );
    if let Some(client) = client {
        reset(client, *guest.provider.core.socket_ids().last().unwrap());
    }
    let read = ShutdownMode::Read;
    assert_eq!(
        guest.shutdown(accepted.unwrap(), read),
        SocketOutcome::Failed(SocketError::NotConnected)
    );
    assert_eq!(
        guest.connect(connector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    events.release();
}

/// A host client resets its connection before the guest accepts it, and the host then gives the
/// same pair of addresses to a guest connect. The accepted connection claims no pair, so closing
/// it leaves the pair held by the connect.
#[test]
fn a_host_addressed_connection_reset_before_its_accept_leaves_its_pair_to_a_later_connect() {
    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_address = socket_address_v4(free.local_addr().unwrap());
    let guest = guest(&["127.0.0.0/8"], &permitting(&[client_address]));
    let listener = guest.reusing_socket();
    let SocketOutcome::Completed(address) = guest.bind(listener, "127.0.0.1:0".parse().unwrap())
    else {
        panic!("the bind failed");
    };
    // SO_REUSEADDR lets this connector share the listener's port, because it binds before the
    // listen.
    let connector = guest.reusing_socket_at(address);
    assert_eq!(guest.listen(listener), SocketOutcome::Completed(address));
    drop(free);
    let client = host_client(client_address, address);
    rustix::net::sockopt::set_socket_linger(&client, Some(Duration::ZERO)).unwrap();
    drop(client);
    // The host frees the pair once the connection in its accept queue sees the reset.
    let server = TcpListener::bind(client_address).unwrap();
    wait_until(
        || {
            matches!(
                guest.connect(connector, client_address),
                SocketOutcome::Completed(
                    SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
                )
            )
        },
        "the host connects the pair again",
    );
    let _server = server.accept().unwrap();
    drop(server);
    let accepted = guest.accept(listener);
    assert_eq!(accepted.remote_address, client_address);
    guest.close(accepted.handle);
    let reconnector = guest.reusing_socket_at(client_address);
    assert_eq!(
        guest.connect(reconnector, address),
        SocketOutcome::Failed(SocketError::AddressNotAvailable)
    );
}

/// A connection through the host that closes both ways before the provider sees its connect
/// complete still frees its pair of addresses for an in-memory connect.
#[test]
fn a_host_addressed_connection_closed_before_its_connect_is_seen_frees_its_pair_of_addresses() {
    close_a_host_addressed_connection_before_its_connect_is_seen(false);
}

/// As
/// [`a_host_addressed_connection_closed_before_its_connect_is_seen_frees_its_pair_of_addresses`],
/// but the guest receives the end of the stream before the provider sees any event from the host.
#[test]
fn a_host_addressed_connection_ending_its_stream_before_its_connect_is_seen_frees_its_pair_of_addresses()
 {
    close_a_host_addressed_connection_before_its_connect_is_seen(true);
}

/// Connects through the host and closes the connection both ways while the event thread is held,
/// so the provider sees no host event.
///
/// Then the guest sees the connection hang up, and an in-memory connect at its pair of addresses
/// must succeed. If `receive` is set, the guest first receives the end of the stream, before the
/// provider sees any host event.
fn close_a_host_addressed_connection_before_its_connect_is_seen(receive: bool) {
    use std::io::Read as _;

    let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = socket_address_v4(host.local_addr().unwrap());
    let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let source = socket_address_v4(free.local_addr().unwrap());
    drop(free);
    let guest = guest(&[], &permitting(&[destination]));
    let connector = guest.reusing_socket_at(source);
    // Hold the event thread until the connection has closed, so that one event reports both the
    // connect completing and the connection ending.
    let events = HeldEventThread::hold(&guest);
    assert_eq!(
        guest.connect(connector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connecting)
    );
    let (mut server, _) = host.accept().unwrap();
    assert_eq!(
        guest.shutdown(connector, ShutdownMode::Write),
        SocketOutcome::Completed(())
    );
    assert_eq!(server.read(&mut [0]).unwrap(), 0);
    server.shutdown(std::net::Shutdown::Write).unwrap();
    // When the connector's host socket acknowledges the server's end of stream, both sockets
    // close. Wait for the server's socket to close.
    wait_until(
        || rustix::net::getpeername(&server) == Err(rustix::io::Errno::NOTCONN),
        "the connection closes",
    );
    if receive {
        let mut data = [0];
        assert_eq!(
            receive_into(
                &guest.process,
                connector,
                &mut data,
                ReceiveFlags::NONE,
                0,
                0
            ),
            Ok(SocketOutcome::Completed(PlatformStreamReceive::EndOfStream))
        );
    } else {
        events.release();
    }
    let hangup = ReadinessFlags::HANGUP;
    wait_for_readiness_publication(&guest.publications, connector, hangup);
    drop((server, host));
    let listener = guest.socket();
    assert_eq!(
        guest.bind(listener, destination),
        SocketOutcome::Completed(destination)
    );
    assert_eq!(
        guest.listen(listener),
        SocketOutcome::Completed(destination)
    );
    let reconnector = guest.reusing_socket_at(source);
    assert_eq!(
        guest.connect(reconnector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    if receive {
        events.release();
    }
}

/// An unbound socket's connect through the host lets a host socket share its port only if the
/// guest's socket set SO_REUSEADDR.
///
/// Runs in a network namespace of its own, for the reason given at
/// [`a_host_addressed_connect_that_fails_later_releases_a_port_the_host_chose`].
#[test]
fn an_unbound_host_addressed_connect_shares_its_port_as_so_reuseaddr_directs() {
    let path = "socket::tests::host_addressing::an_unbound_host_addressed_connect_shares_its_port_as_so_reuseaddr_directs";
    in_network_namespace(path, || {
        ip("link set lo up");
        let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let destination = socket_address_v4(host.local_addr().unwrap());
        let guest = guest(&[], &permitting(&[destination]));
        for (connector, shares) in [(guest.socket(), false), (guest.reusing_socket(), true)] {
            assert!(matches!(
                guest.connect(connector, destination),
                SocketOutcome::Completed(
                    SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
                )
            ));
            wait_until_connected(&guest.process, connector, &guest.publications);
            // A std `TcpListener` sets SO_REUSEADDR. It can bind the port only if the guest's
            // socket set it too.
            let source = guest.name(connector, false).unwrap();
            assert_eq!(TcpListener::bind(source).is_ok(), shares);
        }
    });
}

/// A bind at port 0 takes the port the host would choose for a socket with the guest's
/// SO_REUSEADDR setting. For a socket that sets SO_REUSEADDR, Linux searches the first half of its
/// port range first.
#[test]
fn a_host_addressed_bind_at_port_0_takes_the_port_the_host_would_as_so_reuseaddr_directs() {
    let path = "socket::tests::host_addressing::a_host_addressed_bind_at_port_0_takes_the_port_the_host_would_as_so_reuseaddr_directs";
    in_network_namespace(path, || {
        ip("link set lo up");
        std::fs::write("/proc/sys/net/ipv4/ip_local_port_range", "40000 40003").unwrap();
        // Linux tries odd ports first: 40001, then 40003. For a socket that sets SO_REUSEADDR,
        // it tries the first half of the range: 40001, then 40000.
        let _taken = TcpListener::bind((Ipv4Addr::LOCALHOST, 40001)).unwrap();
        let guest = guest(&[], &SocketPolicy::guest_network());
        for (socket, port) in [(guest.reusing_socket(), 40000), (guest.socket(), 40003)] {
            assert_eq!(
                guest.bind(socket, "127.0.0.1:0".parse().unwrap()),
                SocketOutcome::Completed(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            );
            // Free the port, so that the next bind's choice depends only on its own
            // SO_REUSEADDR.
            guest.close(socket);
        }
    });
}

#[test]
fn unbound_host_addressed_connects_share_the_host_s_port_across_destinations() {
    let path = "socket::tests::host_addressing::unbound_host_addressed_connects_share_the_host_s_port_across_destinations";
    in_network_namespace(path, || {
        ip("link set lo up");
        std::fs::write("/proc/sys/net/ipv4/ip_local_port_range", "48000 48000").unwrap();
        let hosts =
            [40001, 40002].map(|port| TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
        let network = Ipv4Cidr::new(Ipv4Address(Ipv4Addr::LOCALHOST.octets()), 32).unwrap();
        let policy = SocketPolicy::guest_network()
            .with_tcp_destination_rules(&[DestinationRule::new(
                CallerCredential::Unauthenticated,
                network,
                DestinationPortRange::new(Port(40001), Port(40002)).unwrap(),
            )])
            .unwrap();
        let guest = guest(&[], &policy);
        // As with Linux's own sockets, both connects use the host's only ephemeral port, because
        // their peers differ.
        for host in &hosts {
            let connector = guest.socket();
            let destination = socket_address_v4(host.local_addr().unwrap());
            assert!(matches!(
                guest.connect(connector, destination),
                SocketOutcome::Completed(
                    SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
                )
            ));
            wait_until_connected(&guest.process, connector, &guest.publications);
            let (_, client) = host.accept().unwrap();
            assert_eq!(client.port(), 48000);
            assert_eq!(
                guest.name(connector, false),
                Some(socket_address_v4(client))
            );
        }
    });
}

/// An unbound socket's connect through the host, over a route with no source address, still
/// reports its port. Its local address is the unspecified one.
#[test]
fn an_unbound_host_addressed_connect_without_a_host_source_address_names_its_port() {
    let path = "socket::tests::host_addressing::an_unbound_host_addressed_connect_without_a_host_source_address_names_its_port";
    in_network_namespace(path, || {
        ip("link set lo up");
        ip("route add 192.0.2.1/32 dev lo scope link");
        std::fs::write("/proc/sys/net/ipv4/ip_local_port_range", "48000 48000").unwrap();
        let destination = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 80);
        let guest = guest(&[], &permitting(&[destination]));
        let connector = guest.socket();
        assert_eq!(
            guest.connect(connector, destination),
            SocketOutcome::Completed(SocketConnectionStatus::Connecting)
        );
        assert_eq!(
            guest.name(connector, false),
            Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 48000))
        );
    });
}

/// An in-memory connect over a route with no source address of its own comes from the
/// unspecified address, as a host connect does on Linux.
#[test]
fn an_in_memory_connect_without_a_route_source_address_comes_from_none() {
    let path = "socket::tests::host_addressing::an_in_memory_connect_without_a_route_source_address_comes_from_none";
    in_network_namespace(path, || {
        ip("link set lo up");
        // The host owns 10.9.9.9, but its route has no address to send from.
        ip("addr add 10.9.9.9/32 dev lo scope host");
        ip("rule del pref 0");
        ip("rule add pref 1000 lookup local");
        ip("rule add to 10.9.9.9 lookup 100 pref 10");
        ip("route add 10.9.9.9/32 dev lo scope link table 100");
        let guest = guest(&[], &SocketPolicy::guest_network());
        let (listener, address) = guest.unbound_listener();
        let destination = SocketAddrV4::new(Ipv4Addr::new(10, 9, 9, 9), address.port());
        let connector = guest.socket();
        assert_eq!(
            guest.connect(connector, destination),
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        );
        let source = guest.name(connector, false).unwrap();
        assert_eq!(*source.ip(), Ipv4Addr::UNSPECIFIED);
        assert_ne!(source.port(), 0);
        assert_eq!(guest.accept(listener).remote_address, source);
    });
}

#[test]
fn an_unbound_host_addressed_connect_without_a_free_port_can_try_again() {
    let path = "socket::tests::host_addressing::an_unbound_host_addressed_connect_without_a_free_port_can_try_again";
    in_network_namespace(path, || {
        ip("link set lo up");
        std::fs::write("/proc/sys/net/ipv4/ip_local_port_range", "48000 48000").unwrap();
        let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 40001)).unwrap();
        let destination = socket_address_v4(host.local_addr().unwrap());
        let taken = TcpStream::connect(destination).unwrap();
        let guest = guest(&[], &permitting(&[destination]));
        let connector = guest.socket();
        assert_eq!(
            guest.connect(connector, destination),
            SocketOutcome::Failed(SocketError::AddressNotAvailable)
        );
        // As on Linux, the socket stays unconnected, and connects once a port is free.
        rustix::net::sockopt::set_socket_linger(&taken, Some(Duration::ZERO)).unwrap();
        drop(taken);
        assert!(matches!(
            guest.connect(connector, destination),
            SocketOutcome::Completed(
                SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
            )
        ));
        wait_until_connected(&guest.process, connector, &guest.publications);
    });
}

#[test]
fn an_unbound_in_memory_connect_without_a_free_port_can_try_again() {
    let path = "socket::tests::host_addressing::an_unbound_in_memory_connect_without_a_free_port_can_try_again";
    in_network_namespace(path, || {
        ip("link set lo up");
        std::fs::write("/proc/sys/net/ipv4/ip_local_port_range", "48000 48000").unwrap();
        let guest = guest(&[], &SocketPolicy::guest_network());
        let listener = guest.socket();
        let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40001);
        assert_eq!(
            guest.bind(listener, destination),
            SocketOutcome::Completed(destination)
        );
        assert_eq!(
            guest.listen(listener),
            SocketOutcome::Completed(destination)
        );
        let taken = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 48000)).unwrap();
        let connector = guest.socket();
        // The connect fails as a host connect does when the host finds no free port.
        assert_eq!(
            guest.connect(connector, destination),
            SocketOutcome::Failed(SocketError::AddressNotAvailable)
        );
        drop(taken);
        assert_eq!(
            guest.connect(connector, destination),
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        );
    });
}

#[test]
fn address_ownership_not_policy_routing_selects_the_local_listener() {
    let path = "socket::tests::host_addressing::address_ownership_not_policy_routing_selects_the_local_listener";
    in_network_namespace(path, || {
        ip("link set lo up");
        let destination_ip = Ipv4Addr::new(127, 0, 0, 2);
        // In this private namespace, blackhole native traffic to the alias before the local
        // routing rule. The alias still belongs to the namespace.
        ip("rule add priority 100 lookup local");
        ip("rule del priority 0 lookup local");
        ip("rule add priority 50 to 127.0.0.2/32 blackhole");
        ip("rule add priority 51 to 127.255.255.255/32 prohibit");
        let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        assert_eq!(
            probe.connect((destination_ip, 9)).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        let guest = guest(&[], &SocketPolicy::guest_network());
        let listener = guest.socket();
        // The routing rules do not hide that 127.0.0.2 is a local unicast address, or that
        // 127.255.255.255 is a directed broadcast address.
        assert_eq!(
            guest.bind(listener, "127.255.255.255:0".parse().unwrap()),
            SocketOutcome::Failed(SocketError::AddressNotAvailable)
        );
        let SocketOutcome::Completed(destination) =
            guest.bind(listener, "127.0.0.2:0".parse().unwrap())
        else {
            panic!("a UDP route prevented the bind to a local unicast address");
        };
        assert_eq!(
            guest.listen(listener),
            SocketOutcome::Completed(destination)
        );
        let connector = guest.socket();
        assert_eq!(
            guest.connect(connector, destination),
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        );
        let accepted = guest.accept(listener);
        assert_eq!(accepted.local_address, destination);
        assert_eq!(*accepted.remote_address.ip(), destination_ip);
    });
}

/// Whether `token` is the event token of a host-addressed listener's host socket.
fn listener_token(token: u64) -> bool {
    token & LISTENER_EVENT_TOKEN_FLAG != 0
}

/// A guest listener at the wildcard address serves every host address, including a secondary one.
///
/// The host's route to the secondary address selects the primary address as the source. A guest
/// socket that connects without binding an address takes that source. This holds whether the
/// wildcard listener or a listener bound at the secondary address accepts the connection.
#[test]
fn host_addressed_connects_reach_guest_listeners_at_every_host_address() {
    let path = "socket::tests::host_addressing::host_addressed_connects_reach_guest_listeners_at_every_host_address";
    in_network_namespace(path, || {
        let (primary, secondary) = (
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2),
        );
        ip("link set lo up");
        ip("addr add 198.51.100.1/24 dev lo");
        ip("addr add 198.51.100.2/24 dev lo");
        let guest = guest(&[], &SocketPolicy::guest_network());
        let wildcard = guest.socket();
        let SocketOutcome::Completed(wildcard_address) = guest.listen(wildcard) else {
            panic!("the listen failed");
        };
        let exact = guest.socket();
        let SocketOutcome::Completed(exact_address) =
            guest.bind(exact, SocketAddrV4::new(secondary, 0))
        else {
            panic!("the bind failed");
        };
        assert_eq!(guest.listen(exact), SocketOutcome::Completed(exact_address));
        let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
        for (listener, destination) in [
            (
                wildcard,
                SocketAddrV4::new(secondary, wildcard_address.port()),
            ),
            (exact, exact_address),
        ] {
            let connector = guest.socket();
            assert_eq!(guest.connect(connector, destination), connected);
            let source = guest.name(connector, false).unwrap();
            assert_eq!(*source.ip(), primary);
            let accepted = guest.accept(listener);
            assert_eq!(
                (accepted.local_address, accepted.remote_address),
                (destination, source)
            );
        }
    });
}

/// When the host does not let the broker bind a privileged port, the guest's bind of that port
/// fails with `PolicyDenied`, as if policy had refused it. The socket can still bind another port.
#[test]
fn host_addressed_binds_of_ports_the_host_withholds_are_denied() {
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
    // Linux checks the privilege before it checks whether another socket holds the port. So
    // `ADDRINUSE` means the broker has the privilege.
    match rustix::net::bind(host_tcp_socket(), &address) {
        Err(rustix::io::Errno::ACCESS) => {}
        Ok(()) | Err(rustix::io::Errno::ADDRINUSE) => {
            eprintln!("skipped: the host lets the broker bind {address}");
            return;
        }
        Err(error) => panic!("binding {address}: {error}"),
    }
    let guest = guest(&[], &SocketPolicy::guest_network());
    let socket = guest.socket();
    assert_eq!(
        guest.bind(socket, address),
        SocketOutcome::Failed(SocketError::PolicyDenied)
    );
    assert!(matches!(
        guest.bind(socket, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
        SocketOutcome::Completed(_)
    ));
}

/// A host-addressed listener's host socket is watched before it listens.
///
/// This way, a failed watch never leaves a listening host socket that host clients may already
/// have reached. The test connects a host client at the moment of the watch and expects a refusal.
/// It then checks that a client that connects after the listen is accepted.
#[test]
fn host_addressed_listeners_are_watched_before_they_listen() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let hook = TestHook::install(&guest.provider);
    let listener = guest.socket();
    let SocketOutcome::Completed(address) =
        guest.bind(listener, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    let refused = Arc::new(Mutex::new(None));
    hook.act({
        let refused = Arc::clone(&refused);
        move |_, _, point| {
            if matches!(point, HookPoint::Watched(token) if listener_token(token)) {
                let kind = TcpStream::connect(address).map_err(|error| error.kind());
                *refused.lock().unwrap() = Some(kind.err());
            }
        }
    });
    assert_eq!(guest.listen(listener), SocketOutcome::Completed(address));
    hook.stop();
    assert_eq!(
        *refused.lock().unwrap(),
        Some(Some(std::io::ErrorKind::ConnectionRefused))
    );
    let client = TcpStream::connect(address).unwrap();
    let accepted = guest.accept(listener);
    assert_eq!(
        accepted.remote_address,
        socket_address_v4(client.local_addr().unwrap())
    );
}

/// Stale events from a failed host-addressed listen do not complete the socket's next connect.
///
/// The listener's host socket is watched before it listens. A host socket that is not listening
/// polls as writable and hung up, so the poller can report those events. Here the listen fails.
/// The test delivers the stale events after the socket starts a connect, and checks that the
/// connect is still pending.
#[test]
fn events_from_before_a_failed_host_addressed_listen_do_not_complete_a_connect() {
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = socket_address_v4(server.local_addr().unwrap());
    let guest = guest(&[], &permitting(&[destination]));
    let hook = TestHook::install(&guest.provider);
    let socket = guest.reusing_socket();
    let SocketOutcome::Completed(bound) =
        guest.bind(socket, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    // The standard library sets `SO_REUSEADDR` too, so this host listener can bind the guest's
    // port. The guest's listen then fails, because the port already has a listener.
    let _host = TcpListener::bind(bound).unwrap();
    // The listen waits until the event thread receives the host socket's first event. The event
    // thread holds that event until the connect has started. After handling it, the event thread
    // waits again until the test has checked the socket.
    let released = Arc::new(AtomicUsize::new(0));
    hook.act({
        let released = Arc::clone(&released);
        move |hook, _, point| {
            let held = match point {
                HookPoint::Watched(token) if listener_token(token) => {
                    // Search from the start: the event thread can receive the event before this
                    // `Watched` point is recorded.
                    hook.wait_for(0, |point| point == HookPoint::Received(token));
                    return;
                }
                HookPoint::Received(token) if listener_token(token) => 1,
                HookPoint::Handled(token, _) if listener_token(token) => 2,
                _ => return,
            };
            let deadline = Instant::now() + TEST_TIMEOUT;
            while released.load(Ordering::Acquire) < held {
                assert!(
                    Instant::now() < deadline,
                    "the test did not release the event"
                );
                thread::yield_now();
            }
        }
    });
    assert_eq!(
        guest.listen(socket),
        SocketOutcome::Failed(SocketError::AddressInUse)
    );
    let start = hook.len();
    assert_eq!(
        guest.connect(socket, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connecting)
    );
    released.store(1, Ordering::Release);
    hook.wait_for(
        start,
        |point| matches!(point, HookPoint::Handled(token, _) if listener_token(token)),
    );
    let status = litebox_broker_core::socket::status(&guest.process, socket).unwrap();
    assert_eq!(status.status, SocketConnectionStatus::Connecting);
    assert!(
        !guest
            .process
            .check_readiness(socket)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
    released.store(2, Ordering::Release);
    hook.stop();
    wait_until_connected(&guest.process, socket, &guest.publications);
    let (_server, client) = server.accept().unwrap();
    assert_eq!(socket_address_v4(client), bound);
}

/// A loopback address at a port that no socket uses.
fn unused_loopback_address() -> SocketAddrV4 {
    socket_address_v4(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap(),
    )
}

/// An accepted in-memory connection keeps its pair of addresses taken until both ends close, unless
/// a reset ends it.
///
/// The test closes the connector first in one case and the accepted socket first in the other.
/// While either end is open, another socket cannot connect with the same pair.
#[test]
fn an_accepted_in_memory_connection_names_its_pair_until_both_ends_close() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let listener = guest.socket();
    let SocketOutcome::Completed(address) = guest.listen(listener) else {
        panic!("the listen failed");
    };
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    let taken = SocketOutcome::Failed(SocketError::AddressNotAvailable);
    for connector_closes_first in [true, false] {
        let first = guest.reusing_socket();
        let SocketOutcome::Completed(bound) =
            guest.bind(first, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        else {
            panic!("the bind failed");
        };
        let second = guest.reusing_socket();
        assert_eq!(guest.bind(second, bound), SocketOutcome::Completed(bound));
        assert_eq!(guest.connect(first, destination), connected);
        let accepted = guest.accept(listener).handle;
        let (earlier, later) = if connector_closes_first {
            (first, accepted)
        } else {
            (accepted, first)
        };
        guest.close(earlier);
        assert_eq!(guest.connect(second, destination), taken);
        guest.close(later);
        assert_eq!(guest.connect(second, destination), connected);
        guest.close(guest.accept(listener).handle);
        guest.close(second);
    }
}

/// Setting `SO_REUSEADDR` after a bind lets later binds share the port.
///
/// This holds both while the guest socket's host socket holds the port and after the socket
/// connects in memory, when its in-memory connection holds the port.
#[test]
fn reuse_address_set_after_a_host_addressed_bind_shares_the_port() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let listener = guest.socket();
    let SocketOutcome::Completed(address) = guest.listen(listener) else {
        panic!("the listen failed");
    };
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let reuse = SocketOptionValue::ReuseAddress(true);
    for connects in [false, true] {
        let socket = guest.socket();
        let SocketOutcome::Completed(bound) =
            guest.bind(socket, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        else {
            panic!("the bind failed");
        };
        if connects {
            assert_eq!(
                guest.connect(socket, destination),
                SocketOutcome::Completed(SocketConnectionStatus::Connected)
            );
        }
        let other = guest.reusing_socket();
        assert_eq!(
            guest.bind(other, bound),
            SocketOutcome::Failed(SocketError::AddressInUse)
        );
        litebox_broker_core::socket::set_option(&guest.process, socket, reuse).unwrap();
        let name = SocketOptionName::ReuseAddress;
        let value = litebox_broker_core::socket::get_option(&guest.process, socket, name);
        assert_eq!(value, Ok(reuse));
        assert_eq!(guest.bind(other, bound), SocketOutcome::Completed(bound));
        guest.close(other);
        guest.close(socket);
    }
}

/// A listener that stops listening refuses new clients, from the host and from the guest.
///
/// If the guest named the port in its bind, the listener keeps the port until it closes. If the
/// host chose the port, the listener releases it when it stops listening.
#[test]
fn a_stopped_host_addressed_listener_keeps_only_a_port_the_guest_named() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    for named in [true, false] {
        let requested = if named {
            unused_loopback_address()
        } else {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
        };
        let listener = guest.socket();
        let SocketOutcome::Completed(address) = guest.bind(listener, requested) else {
            panic!("the bind failed");
        };
        assert_eq!(guest.listen(listener), SocketOutcome::Completed(address));
        assert_eq!(
            guest.shutdown(listener, ShutdownMode::StopListening),
            SocketOutcome::Completed(())
        );
        let refused = TcpStream::connect(address).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        let connector = guest.socket();
        assert_eq!(
            guest.connect(connector, address),
            SocketOutcome::Failed(SocketError::ConnectionRefused)
        );
        guest.close(connector);
        if named {
            assert!(!host_can_bind(address), "{address}");
        } else {
            wait_until(|| host_can_bind(address), "the listener's port is released");
        }
        guest.close(listener);
        wait_until(|| host_can_bind(address), "the listener's port is released");
    }
}

/// After a wildcard listener closes, the connections it accepted in memory keep its port.
///
/// They hold the port at every host address, though new clients are refused. The connectors do not
/// hold it: the port is released once the accepted connections close, while a connector is still
/// open.
#[test]
fn in_memory_connections_a_closed_listener_accepted_hold_its_port() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let listener = guest.socket();
    let SocketOutcome::Completed(address) = guest.listen(listener) else {
        panic!("the listen failed");
    };
    assert!(address.ip().is_unspecified());
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    let mut connections = Vec::new();
    for _ in 0..2 {
        let connector = guest.socket();
        assert_eq!(
            guest.connect(connector, destination),
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        );
        connections.push((connector, guest.accept(listener).handle));
    }
    guest.close(listener);
    let refused = TcpStream::connect(destination).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(
        guest.connect(guest.socket(), destination),
        SocketOutcome::Failed(SocketError::ConnectionRefused)
    );
    let [
        (first_connector, first_accepted),
        (_second_connector, second_accepted),
    ] = connections[..]
    else {
        unreachable!();
    };
    guest.close(first_connector);
    assert!(!host_can_bind(destination));
    let other_address = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), destination.port());
    assert!(!host_can_bind(other_address));
    guest.close(first_accepted);
    assert!(!host_can_bind(destination));
    guest.close(second_accepted);
    wait_until(
        || host_can_bind(destination),
        "the listener's port is released",
    );
}

/// Aborting a pending connect through the host ends the host's connect and frees its pair of
/// addresses.
///
/// The socket still keeps the port the guest named until it closes. Another socket that shares the
/// port can connect with the same pair, both through the host and in memory.
#[test]
fn an_aborted_host_addressed_connect_keeps_a_port_the_guest_named() {
    // A listener with a full queue drops new connection requests, so connects to it stay pending.
    let server = host_tcp_socket();
    rustix::net::bind(&server, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    rustix::net::listen(&server, 0).unwrap();
    let server = TcpListener::from(server);
    let destination = socket_address_v4(server.local_addr().unwrap());
    let _queued = TcpStream::connect(destination).unwrap();
    let mut queue = [rustix::event::PollFd::new(
        &server,
        rustix::event::PollFlags::IN,
    )];
    let timeout = rustix::event::Timespec {
        tv_sec: TEST_TIMEOUT.as_secs().try_into().unwrap(),
        tv_nsec: 0,
    };
    assert_eq!(rustix::event::poll(&mut queue, Some(&timeout)), Ok(1));
    let guest = guest(&[], &permitting(&[destination]));
    let socket = guest.reusing_socket();
    let SocketOutcome::Completed(bound) = guest.bind(socket, unused_loopback_address()) else {
        panic!("the bind failed");
    };
    assert_eq!(
        guest.connect(socket, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connecting)
    );
    assert_eq!(
        guest.shutdown(socket, ShutdownMode::Both),
        SocketOutcome::Completed(())
    );
    assert_eq!(
        litebox_broker_core::socket::status(&guest.process, socket)
            .unwrap()
            .status,
        SocketConnectionStatus::Failed(SocketError::ConnectionReset)
    );
    assert!(!host_can_bind(bound));
    // The abort ended the host's connect, so another socket that shares the port can connect with
    // the same pair.
    let other = guest.reusing_socket();
    assert_eq!(guest.bind(other, bound), SocketOutcome::Completed(bound));
    assert_eq!(
        guest.connect(other, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connecting)
    );
    guest.close(other);
    // The aborted socket is still open, but it does not block an in-memory connection with the
    // same pair either.
    drop(server);
    let listener = guest.reusing_socket();
    assert_eq!(
        guest.bind(listener, destination),
        SocketOutcome::Completed(destination)
    );
    assert_eq!(
        guest.listen(listener),
        SocketOutcome::Completed(destination)
    );
    let third = guest.reusing_socket();
    assert_eq!(guest.bind(third, bound), SocketOutcome::Completed(bound));
    assert_eq!(
        guest.connect(third, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    guest.close(third);
    guest.close(listener);
    guest.close(socket);
    wait_until(|| host_can_bind(bound), "the socket's port is released");
}

/// A connection holds its pair of addresses in both directions. While a connection from A to B is
/// open, a socket at B cannot connect to A.
#[test]
fn a_host_addressed_connection_takes_its_pair_in_either_direction() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    // A listener, and a socket sharing its port that connects to the other listener.
    let ends = [(); 2].map(|()| {
        let listener = guest.reusing_socket();
        let SocketOutcome::Completed(address) =
            guest.bind(listener, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        else {
            panic!("the bind failed");
        };
        let connector = guest.reusing_socket();
        assert_eq!(
            guest.bind(connector, address),
            SocketOutcome::Completed(address)
        );
        assert_eq!(guest.listen(listener), SocketOutcome::Completed(address));
        (listener, connector, address)
    });
    let [
        (first_listener, first, first_address),
        (second_listener, second, second_address),
    ] = ends;
    let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    assert_eq!(guest.connect(first, second_address), connected);
    let accepted = guest.accept(second_listener).handle;
    assert_eq!(
        guest.connect(second, first_address),
        SocketOutcome::Failed(SocketError::AddressNotAvailable)
    );
    guest.close(first);
    guest.close(accepted);
    assert_eq!(guest.connect(second, first_address), connected);
    guest.close(guest.accept(first_listener).handle);
}

/// Cases of a socket that connects to its own address and port, so that the connection's source
/// and destination are the same. Each case gives the IP that a listener and the socket bind
/// (loopback or the wildcard address), and whether the listener listens.
const OWN_PAIR_CASES: [(Ipv4Addr, bool); 4] = [
    (Ipv4Addr::LOCALHOST, true),
    (Ipv4Addr::UNSPECIFIED, true),
    (Ipv4Addr::LOCALHOST, false),
    (Ipv4Addr::UNSPECIFIED, false),
];

/// Sets up an [`OWN_PAIR_CASES`] case. Returns a listener bound at `ip` that listens if
/// `listening`, a socket that shares the listener's address, and the loopback address at their
/// port.
fn own_pair_case(
    guest: &Guest,
    ip: Ipv4Addr,
    listening: bool,
) -> (ObjectHandle, ObjectHandle, SocketAddrV4) {
    let listener = guest.reusing_socket();
    let SocketOutcome::Completed(address) = guest.bind(listener, SocketAddrV4::new(ip, 0)) else {
        panic!("the bind failed");
    };
    let socket = guest.reusing_socket();
    assert_eq!(
        guest.bind(socket, address),
        SocketOutcome::Completed(address)
    );
    if listening {
        assert_eq!(guest.listen(listener), SocketOutcome::Completed(address));
    }
    let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
    (listener, socket, destination)
}

/// When policy permits a socket's connect to its own address and port, the socket connects to
/// itself through the host, as a host socket would. This holds in every [`OWN_PAIR_CASES`] case.
///
/// The listener accepts nothing, and data the socket sends comes back to it. The test assumes that
/// no packet filter redirects loopback traffic.
#[test]
fn a_permitted_host_addressed_connect_to_its_own_pair_of_addresses_connects_the_socket_to_itself() {
    let loopback = Ipv4Cidr::new(Ipv4Address(Ipv4Addr::LOCALHOST.octets()), 32).unwrap();
    let ports = DestinationPortRange::new(Port(1), Port(u16::MAX)).unwrap();
    let rule = DestinationRule::new(CallerCredential::Unauthenticated, loopback, ports);
    let policy = SocketPolicy::guest_network()
        .with_tcp_destination_rules(&[rule])
        .unwrap();
    let guest = guest(&[], &policy);
    for (ip, listening) in OWN_PAIR_CASES {
        let (listener, socket, destination) = own_pair_case(&guest, ip, listening);
        assert!(matches!(
            guest.connect(socket, destination),
            SocketOutcome::Completed(
                SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
            )
        ));
        if listening {
            let (flags, readiness) = (FileOpenFlags::NONE, guest.readiness.clone());
            let accepted =
                litebox_broker_core::socket::accept(&guest.process, listener, flags, readiness);
            assert_eq!(accepted.err(), Some(BrokerError::WouldBlock));
        }
        let (process, publications) = (&guest.process, &guest.publications);
        wait_until_ready(process, publications, socket, ReadinessFlags::WRITE);
        let sent = send_bytes(process, socket, b"self", SendFlags::NONE);
        assert_eq!(sent, Ok(SocketOutcome::Completed(4)));
        wait_until_ready(process, publications, socket, ReadinessFlags::READ);
        let mut data = [0; 4];
        assert_eq!(
            receive_into(process, socket, &mut data, ReceiveFlags::NONE, 0, 0),
            Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(4)))
        );
        assert_eq!(&data, b"self");
        assert_eq!(guest.name(socket, false).unwrap(), destination);
        guest.close(socket);
        guest.close(listener);
    }
}

/// When no rule permits a socket's connect to its own address and port, the connect stays in
/// memory. This holds in every [`OWN_PAIR_CASES`] case.
///
/// If one of the provider's listeners serves the address, the socket connects to it. Otherwise
/// the connect is refused. The connect must not go through the host, because the host's packet
/// filter could redirect even this connect to another destination.
#[test]
fn an_unpermitted_host_addressed_connect_to_its_own_pair_of_addresses_stays_in_memory() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    for (ip, listening) in OWN_PAIR_CASES {
        let (listener, socket, destination) = own_pair_case(&guest, ip, listening);
        if listening {
            assert_eq!(
                guest.connect(socket, destination),
                SocketOutcome::Completed(SocketConnectionStatus::Connected)
            );
            let accepted = guest.accept(listener);
            assert_eq!(accepted.local_address, destination);
            assert_eq!(accepted.remote_address, destination);
            guest.close(accepted.handle);
        } else {
            assert_eq!(
                guest.connect(socket, destination),
                SocketOutcome::Failed(SocketError::ConnectionRefused)
            );
        }
        guest.close(socket);
        guest.close(listener);
    }
}

/// A socket bound at the wildcard address connects in memory to the listener at its destination
/// when the host does not report the route's source address, even though policy permits a connect
/// through the host.
///
/// Without the source address, nothing shows that the socket connects to itself. So the connect
/// is treated as an ordinary connect to one of the provider's listeners.
#[test]
fn wildcard_connects_without_a_route_source_stay_in_memory() {
    let path =
        "socket::tests::host_addressing::wildcard_connects_without_a_route_source_stay_in_memory";
    in_network_namespace(path, || {
        // TCP would send to 127.0.0.2 from 127.0.0.1. The broker's UDP probe of the route fails,
        // because a UDP socket holds the only ephemeral port.
        ip("link set lo up");
        std::fs::write("/proc/sys/net/ipv4/ip_local_port_range", "48000 48000").unwrap();
        let _udp_port = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 48000)).unwrap();
        let destination = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 40123);
        let guest = guest(&[], &permitting(&[destination]));
        let listener = guest.reusing_socket();
        assert_eq!(
            guest.bind(listener, destination),
            SocketOutcome::Completed(destination)
        );
        let socket = guest.reusing_socket();
        let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, destination.port());
        assert_eq!(
            guest.bind(socket, wildcard),
            SocketOutcome::Completed(wildcard)
        );
        assert_eq!(
            guest.listen(listener),
            SocketOutcome::Completed(destination)
        );
        assert_eq!(
            guest.connect(socket, destination),
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        );
        let (flags, readiness) = (FileOpenFlags::NONE, guest.readiness.clone());
        let accepted =
            litebox_broker_core::socket::accept(&guest.process, listener, flags, readiness);
        let Ok(SocketOutcome::Completed(accepted)) = accepted else {
            panic!("the listener has no connection");
        };
        assert_eq!(accepted.local_address, destination);
        assert_eq!(accepted.remote_address, guest.name(socket, false).unwrap());
    });
}

/// Connections through the host and in-memory connections cannot share a pair of addresses. A pair
/// that one kind holds is taken for the other kind.
#[test]
fn host_addressed_connections_in_memory_and_through_the_host_take_distinct_pairs() {
    let taken = SocketOutcome::Failed(SocketError::AddressNotAvailable);
    // Through the host first. A host listener accepts the guest's connection and then closes. A
    // guest listener binds its port, which it shares with the accepted connection because both set
    // `SO_REUSEADDR`.
    let host = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let destination = socket_address_v4(host.local_addr().unwrap());
    let guest = guest(&[], &permitting(&[destination]));
    let first = guest.reusing_socket();
    let SocketOutcome::Completed(source) =
        guest.bind(first, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    assert!(matches!(
        guest.connect(first, destination),
        SocketOutcome::Completed(
            SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
        )
    ));
    let (_accepted, peer) = host.accept().unwrap();
    assert_eq!(socket_address_v4(peer), source);
    drop(host);
    let listener = guest.reusing_socket();
    assert_eq!(
        guest.bind(listener, destination),
        SocketOutcome::Completed(destination)
    );
    assert_eq!(
        guest.listen(listener),
        SocketOutcome::Completed(destination)
    );
    let second = guest.reusing_socket();
    assert_eq!(guest.bind(second, source), SocketOutcome::Completed(source));
    assert_eq!(guest.connect(second, destination), taken);
    guest.close(first);
    guest.close(second);

    // In memory first. After the guest listener closes, a socket bound at the wildcard address
    // connects through the host. Its route selects a source that gives the in-memory connection's
    // pair, so the connect fails.
    let first = guest.reusing_socket();
    let SocketOutcome::Completed(source) =
        guest.bind(first, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    assert_eq!(
        guest.connect(first, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    let accepted = guest.accept(listener).handle;
    guest.close(listener);
    let second = guest.reusing_socket();
    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, source.port());
    assert_eq!(
        guest.bind(second, wildcard),
        SocketOutcome::Completed(wildcard)
    );
    assert_eq!(guest.connect(second, destination), taken);
    guest.close(accepted);
    guest.close(first);
    // The failed connect left the socket bound. Once the pair is free, the socket connects from the
    // same port.
    let host = TcpListener::bind(destination).unwrap();
    assert!(matches!(
        guest.connect(second, destination),
        SocketOutcome::Completed(
            SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
        )
    ));
    let (_accepted, peer) = host.accept().unwrap();
    assert_eq!(socket_address_v4(peer), source);
    guest.close(second);
}

/// A connect through the host from the wildcard address checks for a taken pair using the source
/// address that TCP actually chooses.
///
/// Here the host routes UDP differently from TCP. A UDP route probe would report a source whose
/// pair an in-memory connection holds, and would wrongly fail the connect.
#[test]
fn host_addressed_wildcard_connect_checks_the_source_tcp_actually_chooses() {
    let path = "socket::tests::host_addressing::host_addressed_wildcard_connect_checks_the_source_tcp_actually_chooses";
    in_network_namespace(path, || {
        ip("link set lo up");
        ip("addr add 127.0.0.2/32 dev lo");
        ip("route add local 127.0.0.3/32 dev lo src 127.0.0.2 table 100");
        ip("rule add priority 100 lookup local");
        ip("rule del priority 0 lookup local");
        ip("rule add priority 50 ipproto udp lookup 100");
        // Use different ports for the destination and the source, so that the later wildcard bind
        // does not overlap the host listener at the destination. The namespace belongs to this
        // test alone, so fixed ports are safe.
        let destination = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), 40123);
        let guest = guest(&[], &permitting(&[destination]));
        let listener = guest.reusing_socket();
        assert_eq!(
            guest.bind(listener, destination),
            SocketOutcome::Completed(destination)
        );
        assert_eq!(
            guest.listen(listener),
            SocketOutcome::Completed(destination)
        );
        let first = guest.reusing_socket();
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        udp.connect(destination).unwrap();
        let udp_ip = *socket_address_v4(udp.local_addr().unwrap()).ip();
        assert_eq!(udp_ip, Ipv4Addr::new(127, 0, 0, 2));
        let SocketOutcome::Completed(first_source) =
            guest.bind(first, SocketAddrV4::new(udp_ip, 40124))
        else {
            panic!("the bind failed");
        };
        assert_eq!(
            guest.connect(first, destination),
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        );
        let _child = guest.accept(listener);
        guest.close(listener);

        let host = TcpListener::bind(destination).unwrap();
        let second = guest.reusing_socket();
        let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, first_source.port());
        assert_eq!(
            guest.bind(second, wildcard),
            SocketOutcome::Completed(wildcard)
        );
        assert!(matches!(
            guest.connect(second, destination),
            SocketOutcome::Completed(
                SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
            )
        ));
        let (_client, peer) = host.accept().unwrap();
        assert_eq!(
            socket_address_v4(peer),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, wildcard.port())
        );
    });
}

/// A listener without `SO_REUSEADDR` stops other binds of its port only while it is open.
///
/// After it closes, a connection it accepted still holds the port. That connection has
/// `SO_REUSEADDR`, so other sockets can then bind the port.
#[test]
fn a_closed_host_addressed_listener_s_refusal_to_share_its_port_ends() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let listener = guest.socket();
    let SocketOutcome::Completed(address) =
        guest.bind(listener, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    assert_eq!(guest.listen(listener), SocketOutcome::Completed(address));
    let connector = guest.socket();
    assert_eq!(
        guest.connect(connector, address),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    let accepted = guest.accept(listener).handle;
    let reuse = SocketOptionValue::ReuseAddress(true);
    litebox_broker_core::socket::set_option(&guest.process, accepted, reuse).unwrap();
    let other = guest.reusing_socket();
    assert_eq!(
        guest.bind(other, address),
        SocketOutcome::Failed(SocketError::AddressInUse)
    );
    guest.close(listener);
    assert!(
        !host_can_bind(address),
        "the accepted connection holds the port"
    );
    wait_until(
        || match guest.bind(other, address) {
            SocketOutcome::Completed(bound) => {
                assert_eq!(bound, address);
                true
            }
            SocketOutcome::Failed(SocketError::AddressInUse) => false,
            outcome @ SocketOutcome::Failed(_) => panic!("binding {address}: {outcome:?}"),
        },
        "the closed listener's port is shared",
    );
    guest.close(other);
    guest.close(connector);
    guest.close(accepted);
}

/// The guest cannot bind an address the host does not own, even though `ip_nonlocal_bind` would
/// let a host socket bind it.
///
/// If the host later drops an address, a guest listener bound there no longer serves connects. A
/// guest socket bound there cannot connect to a guest listener either.
#[test]
fn host_addressed_sockets_at_addresses_the_host_does_not_own_meet_no_listener() {
    let path = "socket::tests::host_addressing::host_addressed_sockets_at_addresses_the_host_does_not_own_meet_no_listener";
    in_network_namespace(path, || {
        ip("link set lo up");
        std::fs::write("/proc/sys/net/ipv4/ip_nonlocal_bind", "1").unwrap();
        let guest = guest(&[], &SocketPolicy::guest_network());
        let exact = guest.socket();
        assert_eq!(
            guest.bind(exact, "192.0.2.1:0".parse().unwrap()),
            SocketOutcome::Failed(SocketError::AddressNotAvailable)
        );
        ip("addr add 192.0.2.1/32 dev lo");
        ip("addr add 192.0.2.7/32 dev lo");
        let SocketOutcome::Completed(exact_address) =
            guest.bind(exact, "192.0.2.1:0".parse().unwrap())
        else {
            panic!("the bind failed");
        };
        assert_eq!(guest.listen(exact), SocketOutcome::Completed(exact_address));
        let connector = guest.socket();
        assert!(matches!(
            guest.bind(connector, "192.0.2.7:0".parse().unwrap()),
            SocketOutcome::Completed(_)
        ));
        ip("addr del 192.0.2.1/32 dev lo");
        ip("addr del 192.0.2.7/32 dev lo");
        assert_eq!(
            guest.connect(guest.socket(), exact_address),
            SocketOutcome::Failed(SocketError::PolicyDenied)
        );
        let wildcard = guest.socket();
        let SocketOutcome::Completed(wildcard_address) = guest.listen(wildcard) else {
            panic!("the listen failed");
        };
        let destination = SocketAddrV4::new(Ipv4Addr::LOCALHOST, wildcard_address.port());
        for _ in 0..2 {
            assert_eq!(
                guest.connect(connector, destination),
                SocketOutcome::Failed(SocketError::NetworkUnreachable)
            );
        }
    });
}

/// A listener refuses a host client whose pair of addresses an in-memory connection already holds,
/// and still accepts the clients queued after it.
///
/// The host does not know about in-memory connections, so it can queue such a client.
#[test]
fn host_addressed_listeners_refuse_host_clients_at_the_pairs_of_in_memory_connections() {
    let guest = guest(&["127.0.0.0/8"], &SocketPolicy::guest_network());
    let listener = guest.reusing_socket();
    let SocketOutcome::Completed(destination) =
        guest.bind(listener, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    assert_eq!(
        guest.listen(listener),
        SocketOutcome::Completed(destination)
    );
    let connector = guest.reusing_socket();
    let SocketOutcome::Completed(source) =
        guest.bind(connector, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    assert_eq!(
        guest.connect(connector, destination),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    let _accepted = guest.accept(listener);
    let colliding = host_tcp_socket();
    rustix::net::sockopt::set_socket_reuseaddr(&colliding, true).unwrap();
    rustix::net::bind(&colliding, &source).unwrap();
    rustix::net::connect(&colliding, &destination).unwrap();
    let mut colliding = TcpStream::from(colliding);
    // The listener becomes ready once the host queues the colliding client, so waiting for it
    // ensures that this client is queued before the next one.
    let ready = ReadinessFlags::READ;
    wait_until_ready(&guest.process, &guest.publications, listener, ready);
    let other = TcpStream::connect(destination).unwrap();
    let deadline = Instant::now() + TEST_TIMEOUT;
    let accepted = loop {
        wait_until_ready_until(
            &guest.process,
            &guest.publications,
            listener,
            ready,
            deadline,
        );
        let (flags, readiness) = (FileOpenFlags::NONE, guest.readiness.clone());
        match litebox_broker_core::socket::accept(&guest.process, listener, flags, readiness) {
            Ok(SocketOutcome::Completed(accepted)) => break accepted,
            Ok(SocketOutcome::Failed(error)) => panic!("the accept failed: {error:?}"),
            Err(BrokerError::WouldBlock) => {
                assert!(Instant::now() < deadline, "the listener accepted nothing");
            }
            Err(error) => panic!("the accept failed: {error:?}"),
        }
    };
    assert_eq!(
        accepted.remote_address,
        socket_address_v4(other.local_addr().unwrap())
    );
    colliding.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    let reset = colliding.read(&mut [0; 1]).unwrap_err();
    assert_eq!(reset.kind(), std::io::ErrorKind::ConnectionReset);
}

/// A connect through the host fails with the host's error when another connection through the host
/// holds its pair of addresses. The socket stays bound, so it can connect to another destination
/// from the same address.
#[test]
fn a_host_addressed_connect_to_a_taken_pair_leaves_the_socket_bound() {
    let servers = [(); 2].map(|()| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
    let destinations = servers
        .each_ref()
        .map(|server| socket_address_v4(server.local_addr().unwrap()));
    let guest = guest(&[], &permitting(&destinations));
    let first = guest.reusing_socket();
    let SocketOutcome::Completed(source) =
        guest.bind(first, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    let second = guest.reusing_socket();
    assert_eq!(guest.bind(second, source), SocketOutcome::Completed(source));
    let started = |outcome| {
        matches!(
            outcome,
            SocketOutcome::Completed(
                SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
            )
        )
    };
    assert!(started(guest.connect(first, destinations[0])));
    assert_eq!(
        guest.connect(second, destinations[0]),
        SocketOutcome::Failed(SocketError::AddressNotAvailable)
    );
    assert!(started(guest.connect(second, destinations[1])));
    let (_accepted, peer) = servers[1].accept().unwrap();
    assert_eq!(socket_address_v4(peer), source);
    assert_eq!(guest.name(second, false).unwrap(), source);
}

/// A connection accepted in memory takes the listener's `SO_REUSEADDR` value from the time of the
/// connect, not the accept. Connections the host accepts likewise take it at their handshake.
///
/// After the listener closes, the accepted connection shares the port according to that value.
#[test]
fn in_memory_connections_take_reuse_address_as_their_listener_had_it_at_the_connect() {
    let guest = guest(&[], &SocketPolicy::guest_network());
    let listener = guest.socket();
    let SocketOutcome::Completed(address) =
        guest.bind(listener, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    assert_eq!(guest.listen(listener), SocketOutcome::Completed(address));
    let reuse = |value| {
        let option = SocketOptionValue::ReuseAddress(value);
        litebox_broker_core::socket::set_option(&guest.process, listener, option).unwrap();
    };
    reuse(true);
    let connector = guest.socket();
    assert_eq!(
        guest.connect(connector, address),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    reuse(false);
    let accepted = guest.accept(listener).handle;
    let name = SocketOptionName::ReuseAddress;
    assert_eq!(
        litebox_broker_core::socket::get_option(&guest.process, accepted, name),
        Ok(SocketOptionValue::ReuseAddress(true))
    );
    guest.close(listener);
    assert!(!host_can_bind(address));
    let other = guest.reusing_socket();
    assert_eq!(
        guest.bind(other, address),
        SocketOutcome::Completed(address)
    );
    guest.close(other);
    guest.close(accepted);
    guest.close(connector);
}

/// A guest datagram that none of the guest's sockets receives goes through the host only if a rule
/// permits it. The socket then accepts replies from that destination, but not datagrams from other
/// host senders. Without a rule, a datagram to one of the host's own addresses is dropped, and a
/// socket connected there gets the connection refused; a datagram elsewhere is denied. A socket
/// connected to a peer that a rule permits sends to it through the host, and accepts its datagrams
/// even before sending any. A refusal that the host reports for the peer fails the next receive or
/// send, even if one of the guest's sockets has since bound at the peer's address.
#[test]
fn host_addressed_datagrams_elsewhere_need_a_rule() {
    let host = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    host.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    let host_address = socket_address_v4(host.local_addr().unwrap());
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    let closed = socket_address_v4(peer.local_addr().unwrap());
    let guest = udp_guest(&[], &permitting_udp(&[host_address, closed]));
    let socket = guest.udp_socket();
    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), host_address.port());
    assert_eq!(
        guest.send(socket, b"denied", Some(remote)),
        SocketOutcome::Failed(SocketError::PolicyDenied)
    );
    let unpermitted = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    unpermitted.set_nonblocking(true).unwrap();
    let unserved = socket_address_v4(unpermitted.local_addr().unwrap());
    assert_eq!(
        guest.send(socket, b"dropped", Some(unserved)),
        SocketOutcome::Completed(7)
    );
    assert_eq!(
        guest.send(socket, b"request", Some(host_address)),
        SocketOutcome::Completed(7)
    );
    let mut data = [0; 8];
    let (length, source) = host.recv_from(&mut data).unwrap();
    assert_eq!(&data[..length], b"request");
    assert_eq!(
        source.port(),
        guest.name(socket, false).map(|bound| bound.port()).unwrap()
    );
    peer.send_to(b"stray", source).unwrap();
    host.send_to(b"reply", source).unwrap();
    assert_eq!(guest.receive(socket), (b"reply".to_vec(), host_address));
    let connected = guest.udp_socket();
    assert_eq!(
        guest.connect(connected, unserved),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    assert_eq!(
        guest.send(connected, b"dropped", None),
        SocketOutcome::Completed(7)
    );
    assert_eq!(
        guest.send(connected, b"dropped", None),
        SocketOutcome::Failed(SocketError::ConnectionRefused)
    );
    assert_eq!(
        unpermitted.recv_from(&mut data).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let refused = guest.udp_socket();
    assert_eq!(
        guest.connect(refused, closed),
        SocketOutcome::Completed(SocketConnectionStatus::Connected)
    );
    let local = guest.name(refused, false).unwrap();
    peer.send_to(b"first", local).unwrap();
    assert_eq!(guest.receive(refused), (b"first".to_vec(), closed));
    assert_eq!(
        guest.send(refused, b"probe", None),
        SocketOutcome::Completed(5)
    );
    let (length, source) = peer.recv_from(&mut data).unwrap();
    assert_eq!(&data[..length], b"probe");
    assert_eq!(socket_address_v4(source), local);
    drop(peer);
    assert_eq!(
        guest.send(refused, b"refused", None),
        SocketOutcome::Completed(7)
    );
    // Unlike a readiness check, this leaves the error with the provider.
    wait_for_readiness_publication(&guest.publications, refused, ReadinessFlags::ERROR);
    let server = guest.udp_socket();
    assert_eq!(guest.bind(server, closed), SocketOutcome::Completed(closed));
    assert_eq!(
        guest.send(server, b"answer", Some(local)),
        SocketOutcome::Completed(6)
    );
    let received =
        receive_datagram_into(&guest.process, refused, &mut data, ReceiveFromFlags::NONE);
    assert_eq!(
        received,
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(guest.receive(refused), (b"answer".to_vec(), closed));
    guest.close(server);
    while guest.publications.try_recv().is_ok() {}
    assert_eq!(
        guest.send(refused, b"refused", None),
        SocketOutcome::Completed(7)
    );
    wait_for_readiness_publication(&guest.publications, refused, ReadinessFlags::ERROR);
    let server = guest.udp_socket();
    assert_eq!(guest.bind(server, closed), SocketOutcome::Completed(closed));
    assert_eq!(
        guest.send(refused, b"failed", None),
        SocketOutcome::Failed(SocketError::ConnectionRefused)
    );
    assert_eq!(
        guest.send(refused, b"served", None),
        SocketOutcome::Completed(6)
    );
    assert_eq!(guest.receive(server), (b"served".to_vec(), local));
}

/// A host-addressed UDP socket accepts datagrams from host senders in its allowed sources and drops
/// the others. It may reply to a sender it accepted without a rule, but may not send to it first.
/// A socket connected to a host address that no rule permits accepts the peer's datagrams only if
/// the peer is an allowed source. It may then reply to the peer, but may not send to it first,
/// even if another of the guest's sockets may already reply to it.
#[test]
fn host_addressed_udp_sockets_admit_host_senders_from_allowed_sources() {
    let guest = udp_guest(&["127.0.0.1/32"], &SocketPolicy::guest_network());
    let socket = guest.udp_socket();
    let SocketOutcome::Completed(address) =
        guest.bind(socket, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
    else {
        panic!("the bind failed");
    };
    let other = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).unwrap();
    let admitted = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let admitted_address = socket_address_v4(admitted.local_addr().unwrap());
    // Being an allowed source does not make an address a permitted destination.
    assert_eq!(
        guest.send(socket, b"probe", Some(admitted_address)),
        SocketOutcome::Completed(5)
    );
    admitted.set_nonblocking(true).unwrap();
    assert_eq!(
        admitted.recv_from(&mut [0; 8]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    admitted.set_nonblocking(false).unwrap();
    admitted.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    other.send_to(b"other", address).unwrap();
    admitted.send_to(b"admitted", address).unwrap();
    assert_eq!(
        guest.receive(socket),
        (b"admitted".to_vec(), admitted_address)
    );
    assert_eq!(
        guest.send(socket, b"reply", Some(admitted_address)),
        SocketOutcome::Completed(5)
    );
    let mut data = [0; 8];
    let (length, source) = admitted.recv_from(&mut data).unwrap();
    assert_eq!(&data[..length], b"reply");
    assert_eq!(socket_address_v4(source), address);
    let connected = guest.udp_socket();
    let other_address = socket_address_v4(other.local_addr().unwrap());
    let connection = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    let tokens = guest.provider.core.udp_event_tokens();
    assert_eq!(guest.connect(connected, other_address), connection);
    let token = guest
        .provider
        .core
        .udp_event_tokens()
        .into_iter()
        .find(|token| !tokens.contains(token))
        .unwrap();
    let local = guest.name(connected, false).unwrap();
    let hook = TestHook::install(&guest.provider);
    let start = hook.len();
    other.send_to(b"other", local).unwrap();
    hook.wait_for_received_handled(start, |received| received == token);
    assert!(!guest.readable(connected));
    assert_eq!(guest.connect(connected, admitted_address), connection);
    assert_eq!(
        guest.send(connected, b"first", None),
        SocketOutcome::Completed(5)
    );
    admitted.set_nonblocking(true).unwrap();
    assert_eq!(
        admitted.recv_from(&mut data).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    admitted.set_nonblocking(false).unwrap();
    assert_eq!(
        guest.send(connected, b"refused", None),
        SocketOutcome::Failed(SocketError::ConnectionRefused)
    );
    admitted.send_to(b"peer", local).unwrap();
    assert_eq!(
        guest.receive(connected),
        (b"peer".to_vec(), admitted_address)
    );
    assert_eq!(
        guest.send(connected, b"reply", None),
        SocketOutcome::Completed(5)
    );
    let (length, source) = admitted.recv_from(&mut data).unwrap();
    assert_eq!(&data[..length], b"reply");
    assert_eq!(socket_address_v4(source), local);
}

/// Host-addressed UDP sockets share an address as SO_REUSEADDR directs, even if a socket sets it
/// after binding. A datagram to the address stays in memory and goes to one of the sockets bound
/// exactly there, as the host would pick: one connected to the sender, or else the newest one not
/// connected elsewhere. Only if every socket bound there is connected elsewhere does the socket
/// bound at the wildcard address get it. The sockets' host sockets hold their ports, including the
/// one that the sender's first send bound.
#[test]
fn host_addressed_udp_sockets_share_an_address_as_so_reuseaddr_directs() {
    let guest = udp_guest(&[], &SocketPolicy::guest_network());
    // The port is free at every address, for the wildcard binding below.
    let port = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let first = guest.udp_socket();
    assert_eq!(
        guest.bind(first, address),
        SocketOutcome::Completed(address)
    );
    let second = guest.udp_socket();
    guest.reuse_address(second);
    assert_eq!(
        guest.bind(second, address),
        SocketOutcome::Failed(SocketError::AddressInUse)
    );
    guest.reuse_address(first);
    assert_eq!(
        guest.bind(second, address),
        SocketOutcome::Completed(address)
    );
    let wildcard = guest.udp_socket();
    guest.reuse_address(wildcard);
    let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, address.port());
    assert_eq!(guest.bind(wildcard, any), SocketOutcome::Completed(any));
    let sender = guest.udp_socket();
    assert_eq!(
        guest.send(sender, b"newest", Some(address)),
        SocketOutcome::Completed(6)
    );
    assert_eq!(guest.receive(second).0, b"newest");
    assert!(!guest.readable(first) && !guest.readable(wildcard));
    let elsewhere = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
    let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    assert_eq!(guest.connect(second, elsewhere), connected);
    assert_eq!(
        guest.send(sender, b"older", Some(address)),
        SocketOutcome::Completed(5)
    );
    let (data, source) = guest.receive(first);
    assert_eq!(data, b"older");
    for port in [address.port(), source.port()] {
        assert!(UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_err());
    }
    assert_eq!(guest.connect(first, source), connected);
    let third = guest.udp_socket();
    guest.reuse_address(third);
    assert_eq!(
        guest.bind(third, address),
        SocketOutcome::Completed(address)
    );
    assert_eq!(
        guest.send(sender, b"peer", Some(address)),
        SocketOutcome::Completed(4)
    );
    assert_eq!(guest.receive(first).0, b"peer");
    assert!(!guest.readable(third) && !guest.readable(wildcard));
    assert_eq!(guest.connect(first, elsewhere), connected);
    assert_eq!(guest.connect(third, elsewhere), connected);
    assert_eq!(
        guest.send(sender, b"wildcard", Some(address)),
        SocketOutcome::Completed(8)
    );
    assert_eq!(guest.receive(wildcard).0, b"wildcard");
}

/// A host-addressed UDP socket that connects keeps the datagrams its new peer already queued for
/// it in memory, in order, as its host socket keeps the peer's, and drops the others.
#[test]
fn a_host_addressed_udp_connect_keeps_the_peer_s_queued_datagrams() {
    let guest = udp_guest(&[], &SocketPolicy::guest_network());
    let bound = |socket| match guest.bind(socket, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)) {
        SocketOutcome::Completed(address) => address,
        bound @ SocketOutcome::Failed(_) => panic!("the bind failed: {bound:?}"),
    };
    let receiver = guest.udp_socket();
    let address = bound(receiver);
    let peer = guest.udp_socket();
    let peer_address = bound(peer);
    let other = guest.udp_socket();
    for (socket, data) in [(peer, b"first"), (other, b"other"), (peer, b"later")] {
        assert_eq!(
            guest.send(socket, data, Some(address)),
            SocketOutcome::Completed(5)
        );
    }
    let connected = SocketOutcome::Completed(SocketConnectionStatus::Connected);
    assert_eq!(guest.connect(receiver, peer_address), connected);
    assert_eq!(guest.receive(receiver), (b"first".to_vec(), peer_address));
    assert_eq!(guest.receive(receiver), (b"later".to_vec(), peer_address));
    assert!(!guest.readable(receiver));
}

/// Only while an inbound proxy listens, it takes the other listeners' host clients, including those
/// that waited when it stopped.
#[test]
fn an_inbound_proxy_takes_other_listeners_host_clients_while_it_listens() {
    // Below the ephemeral ports, which another process's connect could take before the guest
    // binds it.
    let start = 10_000 + std::process::id() % 20_000;
    let proxy_port = (start..32_768)
        .chain(10_000..start)
        .map(|port| u16::try_from(port).unwrap())
        .find(|port| TcpListener::bind((Ipv4Addr::UNSPECIFIED, *port)).is_ok())
        .unwrap();
    let publishing = Publishing {
        tcp_sources: networks(&["127.0.0.0/8"]),
        inbound_interception: Some(crate::publish::InboundInterception {
            port: proxy_port,
            excluded_ports: Vec::new(),
        }),
        ..Publishing::default()
    };
    let guest = guest_publishing(publishing, &SocketPolicy::guest_network());
    let at = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let original = |accepted: &AcceptedBrokerSocket| {
        let name = SocketOptionName::OriginalDestination;
        litebox_broker_core::socket::get_option(&guest.process, accepted.handle, name).unwrap()
    };
    let none = SocketOptionValue::OriginalDestination(None);
    let (app, app_address) = guest.unbound_listener();
    let app_port = app_address.port();
    let _before = TcpStream::connect(at(app_port)).unwrap();
    assert_eq!(original(&guest.accept(app)), none);
    let proxy = guest.socket();
    let proxy_address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, proxy_port);
    assert_eq!(
        guest.bind(proxy, proxy_address),
        SocketOutcome::Completed(proxy_address)
    );
    assert_eq!(guest.listen(proxy), SocketOutcome::Completed(proxy_address));
    let _diverted = TcpStream::connect(at(app_port)).unwrap();
    let readiness = guest.readiness.clone();
    let accepted =
        litebox_broker_core::socket::accept(&guest.process, app, FileOpenFlags::NONE, readiness);
    assert_eq!(accepted.err(), Some(BrokerError::WouldBlock));
    let accepted = guest.accept(proxy);
    assert_eq!(accepted.local_address, at(proxy_port));
    assert_eq!(
        original(&accepted),
        SocketOptionValue::OriginalDestination(Some(at(app_port)))
    );
    let _waiting = TcpStream::connect(at(app_port)).unwrap();
    guest.close(proxy);
    assert_eq!(original(&guest.accept(app)), none);
}
