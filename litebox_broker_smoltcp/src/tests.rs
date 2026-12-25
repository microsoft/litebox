// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The provider through the broker core, as runner processes use it. For
//! external traffic, the link is wired to a second smoltcp stack, the
//! "host" at [`HOST_GATEWAY_IPV4_ADDRESS`], with an echo server.

extern crate std;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use core::time::Duration;

use litebox_broker_core::BrokerCoreLimits;
use litebox_broker_core::readiness::ReadinessSink;
use litebox_broker_core::socket as core_socket;
use litebox_broker_core::test_support::{
    FaultingBuffer, ManualTimerProvider, StreamData, TestBrokerBuilder, receive_data,
    receive_data_from,
};
use litebox_broker_core::timer::TimerProvider as _;
use litebox_broker_core::{
    BrokerError, BrokerProcess, CallerCredential, DestinationPortRange, DestinationRule, Ipv4Cidr,
    ObjectRights, PolicyEngine, Result as BrokerResult, SocketPolicy,
};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::socket::{
    AddressFamily, CreateSocketRequest, IpProtocol, Ipv4Address, MAX_UDP_DATAGRAM_SIZE, Port,
    ReceiveFlags, ReceiveFromFlags, SendFlags, ShutdownMode, SocketConnectionStatus, SocketError,
    SocketOptionName, SocketOptionValue, SocketOutcome, SocketType,
};
use litebox_platform::buffer::Fault;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::storage::RingBuffer;
use smoltcp::wire::{
    ETHERNET_HEADER_LEN, EthernetAddress, HardwareAddress, IPV4_HEADER_LEN, IpCidr, UDP_HEADER_LEN,
};
use spin::Mutex;
use std::sync::mpsc;
use std::thread;

use super::*;

/// The test link's MTU, and the longest frames it sends and receives.
const MTU: usize = 1500;
const ETHERNET_MTU: usize = ETHERNET_HEADER_LEN + MTU;
const MAX_FRAME_SIZE: usize = ETHERNET_MTU + 4;

/// How long a test waits for what must happen, so a regression fails it
/// instead of hanging it.
const TIMEOUT: Duration = Duration::from_secs(10);

/// A handle whose next publication is held, and the channels that report
/// it held and release it.
type Hold = (ObjectHandle, mpsc::Sender<()>, mpsc::Receiver<()>);

#[derive(Default)]
struct Sink(
    Mutex<Vec<(ObjectHandle, ReadinessFlags)>>,
    /// A handle whose next publication waits, before it is recorded, until
    /// released (see [`Sink::hold`]).
    Mutex<Option<Hold>>,
);

impl Sink {
    /// Holds the next publication for `handle`: the first channel reports it
    /// held, the second releases it.
    fn hold(&self, handle: ObjectHandle) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (held, reported) = mpsc::channel();
        let (release, released) = mpsc::channel();
        *self.1.lock() = Some((handle, held, released));
        (reported, release)
    }
}

impl ReadinessSink for Sink {
    fn max_tracked_objects(&self) -> usize {
        64
    }

    fn publish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> BrokerResult<()> {
        let hold = self.1.lock().take_if(|(held, ..)| *held == handle);
        if let Some((_, held, release)) = hold {
            held.send(()).unwrap();
            release.recv_timeout(TIMEOUT).unwrap();
        }
        self.0.lock().push((handle, readiness));
        Ok(())
    }

    fn republish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> BrokerResult<()> {
        self.publish(handle, readiness)
    }

    fn retire(&self, _handle: ObjectHandle) {}
}

/// A wire between the guest's link and the host's device.
#[derive(Default)]
struct Wire {
    to_guest: Mutex<VecDeque<Vec<u8>>>,
    to_host: Mutex<VecDeque<Vec<u8>>>,
    /// Frames to the host are lost.
    cut: core::sync::atomic::AtomicBool,
    /// The link does not interrupt: the stack polls it.
    polled: bool,
    /// How many more frames the device takes, if limited.
    budget: Mutex<Option<usize>>,
    /// The identification of the host's next fragmented packet.
    host_ident: core::sync::atomic::AtomicU16,
    /// The link's MTU is passt's, [`LARGE_MTU`], not [`MTU`].
    large: bool,
}

const LARGE_MTU: usize = 65520;

impl Network for Wire {
    fn mac(&self) -> [u8; 6] {
        [0x02, 0, 0, 0, 0, 0x15]
    }

    fn mtu(&self) -> usize {
        if self.large { LARGE_MTU } else { MTU }
    }

    fn receive(&self, frame: &mut [u8]) -> Option<usize> {
        let received = self.to_guest.lock().pop_front()?;
        let len = received.len().min(frame.len());
        frame[..len].copy_from_slice(&received[..len]);
        Some(received.len())
    }

    fn can_transmit(&self) -> bool {
        self.budget.lock().is_none_or(|frames| frames > 0)
    }

    fn transmit(&self, frame: &[u8]) -> bool {
        assert!(frame.len() <= ETHERNET_HEADER_LEN + self.mtu());
        if let Some(frames) = &mut *self.budget.lock() {
            *frames -= 1;
        }
        if !self.cut.load(Ordering::Relaxed) {
            self.to_host.lock().push_back(frame.to_vec());
        }
        true
    }

    fn interrupts(&self) -> bool {
        !self.polled
    }
}

/// The host's device, which takes and sends whole IPv4 packets: it
/// reassembles the guest's fragments and fragments packets to the guest
/// itself, so that the tests build smoltcp without fragmentation, as the
/// code under test.
struct HostDevice {
    wire: &'static Wire,
    /// Packets from the guest being reassembled, by identification: the
    /// first fragment's frame, and the payload so far.
    partial: alloc::collections::BTreeMap<u16, (Vec<u8>, Vec<u8>)>,
}

impl HostDevice {
    fn new(wire: &'static Wire) -> Self {
        Self {
            wire,
            partial: alloc::collections::BTreeMap::new(),
        }
    }

    /// The next frame from the guest with a whole packet.
    fn next_frame(&mut self) -> Option<Vec<u8>> {
        use smoltcp::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet};
        loop {
            let frame = self.wire.to_host.lock().pop_front()?;
            let ethernet = EthernetFrame::new_checked(&frame[..]).unwrap();
            if ethernet.ethertype() != EthernetProtocol::Ipv4 {
                return Some(frame);
            }
            let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
            if !ip.more_frags() && ip.frag_offset() == 0 {
                return Some(frame);
            }
            let (head, payload) = self.partial.entry(ip.ident()).or_default();
            assert_eq!(payload.len(), usize::from(ip.frag_offset()));
            if head.is_empty() {
                head.extend_from_slice(&frame[..ETHERNET_HEADER_LEN + IPV4_HEADER_LEN]);
            }
            payload.extend_from_slice(ip.payload());
            if !ip.more_frags() {
                let (mut whole, payload) = self.partial.remove(&ip.ident()).unwrap();
                whole.extend_from_slice(&payload);
                let mut ip = Ipv4Packet::new_unchecked(&mut whole[ETHERNET_HEADER_LEN..]);
                ip.set_total_len(u16::try_from(IPV4_HEADER_LEN + payload.len()).unwrap());
                ip.set_more_frags(false);
                ip.set_frag_offset(0);
                ip.fill_checksum();
                return Some(whole);
            }
        }
    }
}

impl phy::Device for HostDevice {
    type RxToken<'a> = HostRx;
    type TxToken<'a> = HostTx;

    fn receive(&mut self, _now: smoltcp::time::Instant) -> Option<(HostRx, HostTx)> {
        let frame = self.next_frame()?;
        Some((HostRx(frame), HostTx(self.wire)))
    }

    fn transmit(&mut self, _now: smoltcp::time::Instant) -> Option<HostTx> {
        Some(HostTx(self.wire))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = ETHERNET_HEADER_LEN + usize::from(u16::MAX);
        capabilities
    }
}

struct HostRx(Vec<u8>);

impl phy::RxToken for HostRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct HostTx(&'static Wire);

impl phy::TxToken for HostTx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        use smoltcp::wire::{EthernetFrame, Ipv4Packet};
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        let mut to_guest = self.0.to_guest.lock();
        if len <= ETHERNET_MTU {
            to_guest.push_back(frame);
        } else {
            let ethernet = EthernetFrame::new_checked(&frame[..]).unwrap();
            let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
            let ident = self.0.host_ident.fetch_add(1, Ordering::Relaxed);
            to_guest.extend(fragments_to_guest(ip.next_header(), ident, ip.payload()));
        }
        result
    }
}

/// The host at the gateway address, echoing TCP on [`ECHO_PORT`].
struct Host {
    interface: Interface,
    device: HostDevice,
    sockets: SocketSet<'static>,
    echo: smoltcp::iface::SocketHandle,
    /// The echo server stops reading: its window closes.
    paused: bool,
}

const ECHO_PORT: u16 = 7;

impl Host {
    fn new(wire: &'static Wire, clock: &ManualTimerProvider) -> Self {
        let mut device = HostDevice::new(wire);
        let config = Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0, 0, 0, 0, 0x01,
        ])));
        let mut interface = Interface::new(config, &mut device, timestamp(clock.now()));
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(HOST_GATEWAY_IPV4_ADDRESS.into(), 24))
                .unwrap();
        });
        let mut sockets = SocketSet::new(vec![]);
        let mut echo = tcp::Socket::new(
            RingBuffer::new(vec![0; 64 * 1024]),
            RingBuffer::new(vec![0; 64 * 1024]),
        );
        echo.listen(ECHO_PORT).unwrap();
        let echo = sockets.add(echo);
        Self {
            interface,
            device,
            sockets,
            echo,
            paused: false,
        }
    }

    /// Sends `last` on the echo connection, and closes it; it echoes no more.
    fn close_echo(&mut self, last: &[u8]) {
        self.paused = true;
        let echo = self.sockets.get_mut::<tcp::Socket>(self.echo);
        assert_eq!(echo.send_slice(last), Ok(last.len()));
        echo.close();
    }

    fn poll(&mut self, clock: &ManualTimerProvider) {
        self.interface
            .poll(timestamp(clock.now()), &mut self.device, &mut self.sockets);
        let echo = self.sockets.get_mut::<tcp::Socket>(self.echo);
        let mut buffer = [0; 4096];
        while !self.paused
            && echo.can_recv()
            && echo.send_capacity() - echo.send_queue() >= buffer.len()
        {
            let n = echo.recv_slice(&mut buffer).unwrap();
            assert_eq!(echo.send_slice(&buffer[..n]).unwrap(), n);
        }
    }
}

struct Test {
    clock: Arc<ManualTimerProvider>,
    provider: Arc<SmoltcpSocketProvider>,
    broker: litebox_broker_core::test_support::TestBroker,
    sink: Arc<Sink>,
}

/// A policy that allows every destination.
fn anywhere() -> SocketPolicy {
    let anywhere = [DestinationRule::new(
        CallerCredential::Unauthenticated,
        Ipv4Cidr::new(Ipv4Address([0, 0, 0, 0]), 0).unwrap(),
        DestinationPortRange::new(Port(1), Port(u16::MAX)).unwrap(),
    )];
    SocketPolicy::guest_network()
        .with_tcp_destination_rules(&anywhere)
        .unwrap()
        .with_udp_destination_rules(&anywhere)
        .unwrap()
}

/// Std's hasher keys are random.
fn random() -> u64 {
    use core::hash::BuildHasher as _;
    std::collections::hash_map::RandomState::new().hash_one(0)
}

impl Test {
    fn new(link: Option<&'static dyn Network>) -> Self {
        Self::with_limits(link, &BrokerCoreLimits::DEFAULT)
    }

    /// `limits` for the stack; the broker core keeps its defaults.
    fn with_limits(link: Option<&'static dyn Network>, limits: &BrokerCoreLimits) -> Self {
        Self::with(link, limits, Publishing::default(), &anywhere())
    }

    fn with(
        link: Option<&'static dyn Network>,
        limits: &BrokerCoreLimits,
        publishing: Publishing,
        policy: &SocketPolicy,
    ) -> Self {
        Self::configured(link, limits, publishing, Ipv4Config::default(), policy)
    }

    fn configured(
        link: Option<&'static dyn Network>,
        limits: &BrokerCoreLimits,
        publishing: Publishing,
        ipv4: Ipv4Config,
        policy: &SocketPolicy,
    ) -> Self {
        Self::with_policy(
            link,
            limits,
            publishing,
            ipv4,
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_socket_policy(*policy),
        )
    }

    fn with_policy(
        link: Option<&'static dyn Network>,
        limits: &BrokerCoreLimits,
        publishing: Publishing,
        ipv4: Ipv4Config,
        policy: PolicyEngine,
    ) -> Self {
        let clock = Arc::new(ManualTimerProvider::default());
        // Not at the clock's origin.
        clock.advance(Duration::from_secs(1));
        let provider = Arc::new(SmoltcpSocketProvider::new(
            limits.max_sockets,
            limits.max_sockets_per_process,
            clock.clone(),
            link,
            publishing,
            ipv4,
            random,
        ));
        let broker = TestBrokerBuilder::new(policy)
            .with_socket_provider(provider.clone())
            .build()
            .unwrap();
        Self {
            clock,
            provider,
            broker,
            sink: Arc::new(Sink::default()),
        }
    }

    fn process(&self) -> Arc<BrokerProcess> {
        self.broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap()
    }

    fn socket(&self, process: &BrokerProcess, socket_type: SocketType) -> ObjectHandle {
        let protocol = match socket_type {
            SocketType::Stream => IpProtocol::Tcp,
            _ => IpProtocol::Udp,
        };
        core_socket::create(
            process,
            CreateSocketRequest {
                address_family: AddressFamily::Ipv4,
                socket_type,
                protocol,
                flags: FileOpenFlags::NONE,
            },
            self.sink.clone(),
        )
        .unwrap()
    }

    fn accept(
        &self,
        process: &BrokerProcess,
        listener: ObjectHandle,
    ) -> core_socket::AcceptedBrokerSocket {
        let Ok(SocketOutcome::Completed(client)) =
            core_socket::accept(process, listener, FileOpenFlags::NONE, self.sink.clone())
        else {
            panic!("accept failed")
        };
        client
    }

    /// The last readiness published for `handle`.
    fn published(&self, handle: ObjectHandle) -> Option<ReadinessFlags> {
        self.sink
            .0
            .lock()
            .iter()
            .rev()
            .find(|(published, _)| *published == handle)
            .map(|&(_, flags)| flags)
    }
}

fn address(ip: [u8; 4], port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::from(ip), port)
}

fn receive(
    process: &BrokerProcess,
    handle: ObjectHandle,
    length: usize,
) -> BrokerResult<SocketOutcome<StreamData>> {
    receive_data(process, handle, length, ReceiveFlags::NONE, 0, 0)
}

#[expect(clippy::unnecessary_wraps, reason = "compared with receive results")]
fn received(data: &[u8]) -> BrokerResult<SocketOutcome<StreamData>> {
    Ok(SocketOutcome::Completed(StreamData::Received(
        data.to_vec(),
    )))
}

const END: BrokerResult<SocketOutcome<StreamData>> =
    Ok(SocketOutcome::Completed(StreamData::EndOfStream));

/// A listener in one process, a connection to it from another, accepted.
struct Pair {
    server: Arc<BrokerProcess>,
    client: Arc<BrokerProcess>,
    listener: ObjectHandle,
    connector: ObjectHandle,
    accepted: ObjectHandle,
}

fn pair(test: &Test, destination: [u8; 4]) -> Pair {
    let server = test.process();
    let client = test.process();
    let listener = test.socket(&server, SocketType::Stream);
    let bound = address([0, 0, 0, 0], 8080);
    assert_eq!(
        core_socket::bind(&server, listener, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    assert_eq!(
        core_socket::listen(&server, listener, 4),
        Ok(SocketOutcome::Completed(bound))
    );
    assert_eq!(test.published(listener), Some(ReadinessFlags::default()));
    let connector = test.socket(&client, SocketType::Stream);
    // Guest connections complete within the call.
    assert_eq!(
        core_socket::connect(&client, connector, address(destination, 8080)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(test.published(listener), Some(ReadinessFlags::READ));
    let accepted = test.accept(&server, listener);
    let local = core_socket::status(&client, connector)
        .unwrap()
        .local_address
        .unwrap();
    assert_eq!(accepted.remote_address, local);
    assert_eq!(accepted.local_address, address(destination, 8080));
    assert_eq!(*local.ip(), Ipv4Addr::from(destination));
    Pair {
        server,
        client,
        listener,
        connector,
        accepted: accepted.handle,
    }
}

#[test]
fn only_the_configured_guest_ip_and_loopback_are_internal() {
    let guest = Ipv4Addr::new(10, 244, 1, 9);
    let gateway = Ipv4Addr::new(10, 244, 1, 1);
    let test = Test::configured(
        None,
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        Ipv4Config::new(guest, 20, gateway).unwrap(),
        &SocketPolicy::guest_network(),
    );
    let pair = pair(&test, guest.octets());
    let process = &pair.client;
    let udp = test.socket(process, SocketType::Datagram);
    for ip in [GUEST_IPV4_ADDRESS, gateway, Ipv4Addr::new(10, 244, 1, 10)] {
        let external = SocketAddrV4::new(ip, 8080);
        assert_eq!(
            core_socket::bind(process, udp, external),
            Ok(SocketOutcome::Failed(SocketError::AddressNotAvailable))
        );
        for kind in [SocketType::Stream, SocketType::Datagram] {
            let socket = test.socket(process, kind);
            assert_eq!(
                core_socket::connect(process, socket, external),
                Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
            );
        }
    }
    let local = SocketAddrV4::new(guest, 8080);
    assert_eq!(
        core_socket::bind(process, udp, local),
        Ok(SocketOutcome::Completed(local))
    );
}

#[test]
fn guest_tcp_connections_carry_data_and_half_close() {
    let test = Test::new(None);
    for destination in [[127, 0, 0, 1], GUEST_IPV4_ADDRESS.octets()] {
        let pair = pair(&test, destination);
        assert_eq!(
            core_socket::send(&pair.client, pair.connector, b"ping", SendFlags::NONE),
            Ok(SocketOutcome::Completed(4))
        );
        assert!(
            test.published(pair.accepted)
                .unwrap()
                .contains(ReadinessFlags::READ | ReadinessFlags::WRITE)
        );
        // A peek at an offset leaves the data.
        assert_eq!(
            receive_data(&pair.server, pair.accepted, 4, ReceiveFlags::PEEK, 0, 4),
            received(b"ping")
        );
        assert_eq!(receive(&pair.server, pair.accepted, 2), received(b"pi"));
        assert_eq!(receive(&pair.server, pair.accepted, 8), received(b"ng"));
        assert_eq!(
            receive(&pair.server, pair.accepted, 8),
            Err(BrokerError::WouldBlock)
        );

        assert_eq!(
            core_socket::shutdown(&pair.client, pair.connector, ShutdownMode::Write),
            Ok(SocketOutcome::Completed(()))
        );
        assert!(
            test.published(pair.accepted)
                .unwrap()
                .contains(ReadinessFlags::READ | ReadinessFlags::HANGUP)
        );
        assert_eq!(receive(&pair.server, pair.accepted, 8), END);
        // The other direction stays open.
        assert_eq!(
            core_socket::send(&pair.server, pair.accepted, b"pong", SendFlags::NONE),
            Ok(SocketOutcome::Completed(4))
        );
        assert_eq!(receive(&pair.client, pair.connector, 8), received(b"pong"));

        pair.client.close_object_reference(pair.connector).unwrap();
        assert_eq!(receive(&pair.server, pair.accepted, 8), END);
        // As on the userland broker, which reports its socket pair's `EPIPE`
        // so.
        assert_eq!(
            core_socket::send(&pair.server, pair.accepted, b"x", SendFlags::NONE),
            Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
        );
        pair.server.close_object_reference(pair.accepted).unwrap();
        pair.server.close_object_reference(pair.listener).unwrap();
        test.provider.poll();
    }
}

#[test]
fn a_diverted_connection_keeps_its_route_and_destination_without_granting_egress() {
    let proxy = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 15001);
    let test = Test::with_policy(
        None,
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        Ipv4Config::default(),
        PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
            .with_socket_policy(SocketPolicy::guest_network())
            .with_tcp_interception_port(Some(proxy.port())),
    );
    let (server, listener) = listener(&test, proxy, 4);
    let mut other = test.broker.clone();
    other.fs = Arc::new(litebox_broker_core::fs::UnsupportedFileService);
    let app = other
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let client = test.socket(&app, SocketType::Stream);
    let outside = address([192, 0, 2, 1], 80);
    assert_eq!(
        core_socket::connect(&app, client, outside),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(core_socket::get_name(&app, client, true), Ok(Some(outside)));
    let accepted = test.accept(&server, listener);
    assert_eq!(accepted.local_address, proxy);
    assert_eq!(*accepted.remote_address.ip(), GUEST_IPV4_ADDRESS);
    assert_eq!(
        core_socket::get_name(&app, client, false),
        Ok(Some(accepted.remote_address))
    );
    assert_eq!(
        core_socket::get_option(
            &server,
            accepted.handle,
            SocketOptionName::OriginalDestination
        ),
        Ok(SocketOptionValue::OriginalDestination(Some(outside)))
    );
    let upstream = test.socket(&server, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&server, upstream, outside),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
}

#[test]
fn an_aborted_guest_connection_resets_its_peer_once() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    // A peek chunk's worth, unread.
    let chunk = litebox_broker_protocol::socket::MAX_SOCKET_TRANSFER_SIZE;
    let data = vec![1; chunk as usize];
    assert_eq!(
        core_socket::send(&pair.server, pair.accepted, &data, SendFlags::NONE),
        Ok(SocketOutcome::Completed(data.len()))
    );
    assert_eq!(
        core_socket::shutdown(&pair.server, pair.accepted, ShutdownMode::Abort),
        Ok(SocketOutcome::Completed(()))
    );
    pair.server.close_object_reference(pair.accepted).unwrap();
    assert!(
        test.published(pair.connector)
            .unwrap()
            .contains(ReadinessFlags::ERROR | ReadinessFlags::HANGUP)
    );
    // A peek past it ends there, and leaves the reset, as on Linux.
    let peek = |offset| {
        receive_data(
            &pair.client,
            pair.connector,
            chunk as usize,
            ReceiveFlags::PEEK,
            offset,
            offset + chunk,
        )
    };
    assert_eq!(peek(0), received(&data));
    assert_eq!(
        peek(chunk),
        Ok(SocketOutcome::Completed(StreamData::EndOfStream))
    );
    assert_eq!(
        receive(&pair.client, pair.connector, chunk as usize),
        received(&data)
    );
    assert_eq!(
        receive(&pair.client, pair.connector, 8),
        Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
    );
    assert_eq!(receive(&pair.client, pair.connector, 8), END);
}

#[test]
fn a_listener_stops_and_frees_its_port() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    assert_eq!(
        core_socket::shutdown(&pair.server, pair.listener, ShutdownMode::StopListening),
        Ok(SocketOutcome::Completed(()))
    );
    let late = test.socket(&pair.client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&pair.client, late, address([127, 0, 0, 1], 8080)),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    // The accepted connection outlives its listener.
    assert_eq!(
        core_socket::send(&pair.client, pair.connector, b"still", SendFlags::NONE),
        Ok(SocketOutcome::Completed(5))
    );
    assert_eq!(receive(&pair.server, pair.accepted, 8), received(b"still"));
}

#[test]
fn guest_datagrams_carry_their_source_and_respect_the_peer() {
    let test = Test::new(None);
    let process = test.process();
    let a = test.socket(&process, SocketType::Datagram);
    let b = test.socket(&process, SocketType::Datagram);
    let c = test.socket(&process, SocketType::Datagram);
    let b_address = address([0, 0, 0, 0], 5000);
    assert_eq!(
        core_socket::bind(&process, b, b_address),
        Ok(SocketOutcome::Completed(b_address))
    );
    let to_b = address([127, 0, 0, 1], 5000);
    // Larger than an Ethernet frame: between guest sockets, delivered whole.
    let big = vec![7; 8000];
    assert_eq!(
        core_socket::send_to(&process, a, &big, SendFlags::NONE, Some(to_b)),
        Ok(SocketOutcome::Completed(big.len()))
    );
    let SocketOutcome::Completed(datagram) =
        receive_data_from(&process, b, 100, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert_eq!(datagram.data, big[..100]);
    assert_eq!(datagram.datagram_length, big.len());
    assert_eq!(*datagram.source_address.ip(), Ipv4Addr::LOCALHOST);

    // Connected to `a`, `b` drops what `c` sends.
    assert_eq!(
        core_socket::connect(&process, b, datagram.source_address),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    for (from, data) in [(c, b"from c"), (a, b"from a")] {
        assert_eq!(
            core_socket::send_to(&process, from, &data, SendFlags::NONE, Some(to_b)),
            Ok(SocketOutcome::Completed(6))
        );
    }
    let SocketOutcome::Completed(datagram) =
        receive_data_from(&process, b, 100, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert_eq!(datagram.data, b"from a");
    assert_eq!(
        receive_data_from(&process, b, 100, ReceiveFromFlags::NONE).map(|_| ()),
        Err(BrokerError::WouldBlock)
    );
}

#[test]
fn without_a_link_external_destinations_are_unreachable() {
    let test = Test::new(None);
    let process = test.process();
    let tcp = test.socket(&process, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&process, tcp, address([192, 0, 2, 1], 80)),
        Ok(SocketOutcome::Failed(SocketError::NetworkUnreachable))
    );
    let udp = test.socket(&process, SocketType::Datagram);
    assert_eq!(
        core_socket::send_to(
            &process,
            udp,
            b"x",
            SendFlags::NONE,
            Some(address([192, 0, 2, 1], 53))
        ),
        Ok(SocketOutcome::Failed(SocketError::NetworkUnreachable))
    );
    assert_eq!(test.provider.next_deadline(), None);
}

/// Runs both stacks, a millisecond at a time, until `done`.
fn pump(test: &Test, host: &mut Host, mut done: impl FnMut(&mut Host) -> bool) {
    for _ in 0..10_000 {
        test.provider.poll();
        host.poll(&test.clock);
        if done(host) {
            return;
        }
        test.clock.advance(Duration::from_millis(1));
    }
    panic!("no progress");
}

#[test]
fn external_tcp_reaches_the_host_through_the_link() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Stream);
    let echo = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, ECHO_PORT);
    assert_eq!(
        core_socket::connect(&process, socket, echo),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    pump(&test, &mut host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::WRITE))
    });
    let status = core_socket::status(&process, socket).unwrap();
    assert_eq!(status.status, SocketConnectionStatus::Connected);
    assert_eq!(*status.local_address.unwrap().ip(), GUEST_IPV4_ADDRESS);

    // Several windows' worth each way.
    let sent: Vec<u8> = (0..300_000u32).map(|i| (i * 13).to_le_bytes()[0]).collect();
    let mut written = 0;
    let mut echoed = Vec::new();
    pump(&test, &mut host, |_| {
        if written < sent.len() {
            let chunk = &sent[written..][..(sent.len() - written).min(32 * 1024)];
            match core_socket::send(&process, socket, &chunk, SendFlags::NONE) {
                Ok(SocketOutcome::Completed(n)) => written += n,
                Err(BrokerError::WouldBlock) => {}
                other => panic!("send: {other:?}"),
            }
        }
        match receive(&process, socket, 32 * 1024) {
            Ok(SocketOutcome::Completed(StreamData::Received(data))) => {
                echoed.extend(data);
            }
            Err(BrokerError::WouldBlock) => {}
            other => panic!("receive: {other:?}"),
        }
        echoed.len() == sent.len()
    });
    assert_eq!(echoed, sent);
}

#[test]
fn a_send_whose_copy_faults_where_the_send_queue_wraps_sends_nothing() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    host.paused = true;
    let host_queue = |host: &Host| host.sockets.get::<tcp::Socket>(host.echo).recv_queue();
    let send = |data: &[u8]| {
        let chunk = litebox_broker_protocol::socket::MAX_SOCKET_TRANSFER_SIZE as usize;
        for chunk in data.chunks(chunk) {
            assert_eq!(
                core_socket::send(&process, socket, &chunk, SendFlags::NONE),
                Ok(SocketOutcome::Completed(chunk.len()))
            );
        }
    };
    // The host takes the first 48 KiB, which empties the send queue, and the
    // first 16 KiB of the next 48 KiB, which leaves the queue's free room
    // wrapping around its end.
    let first = vec![1; 48 * 1024];
    let second = vec![2; 48 * 1024];
    send(&first);
    pump(&test, &mut host, |host| host_queue(host) == first.len());
    run_for(
        &test,
        &mut host,
        Duration::from_millis(100),
        Duration::from_millis(1),
    );
    send(&second);
    pump(&test, &mut host, |host| host_queue(host) == 64 * 1024);
    run_for(
        &test,
        &mut host,
        Duration::from_millis(100),
        Duration::from_millis(1),
    );
    assert_eq!(
        core_socket::send(
            &process,
            socket,
            &FaultingBuffer::new(32 * 1024, 20 * 1024),
            SendFlags::NONE
        ),
        Err(Fault.into())
    );
    host.paused = false;
    let mut echoed = Vec::new();
    let expected = [first, second].concat();
    pump(&test, &mut host, |_| {
        if let Ok(SocketOutcome::Completed(StreamData::Received(data))) =
            receive(&process, socket, 32 * 1024)
        {
            echoed.extend(data);
        }
        echoed.len() >= expected.len()
    });
    run_for(
        &test,
        &mut host,
        Duration::from_millis(100),
        Duration::from_millis(1),
    );
    assert_eq!(receive(&process, socket, 1), Err(BrokerError::WouldBlock));
    assert!(echoed == expected, "{} bytes echoed", echoed.len());
}

#[test]
fn external_udp_goes_through_the_gateway() {
    let wire: &'static Wire = Box::leak(Box::default());
    // The guest has no connected subnet. It must resolve the configured next hop on the wire.
    let test = Test::configured(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        Ipv4Config::new(GUEST_IPV4_ADDRESS, 32, HOST_GATEWAY_IPV4_ADDRESS).unwrap(),
        &anywhere(),
    );
    let mut host = Host::new(wire, &test.clock);
    let mut udp = smoltcp::socket::udp::Socket::new(
        smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
            vec![0; 4096],
        ),
        smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
            vec![0; 4096],
        ),
    );
    udp.bind(53).unwrap();
    let host_udp = host.sockets.add(udp);

    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let host_address = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    // A datagram whose copy faults is not sent, so the host sees only the
    // query.
    assert_eq!(
        core_socket::send_to(
            &process,
            socket,
            &FaultingBuffer::new(5, 0),
            SendFlags::NONE,
            Some(host_address)
        ),
        Err(Fault.into())
    );
    assert_eq!(
        core_socket::send_to(
            &process,
            socket,
            b"query",
            SendFlags::NONE,
            Some(host_address)
        ),
        Ok(SocketOutcome::Completed(5))
    );
    let mut from = None;
    pump(&test, &mut host, |host| {
        let udp = host
            .sockets
            .get_mut::<smoltcp::socket::udp::Socket>(host_udp);
        if let Ok((data, meta)) = udp.recv() {
            assert_eq!(data, b"query");
            from = Some(meta.endpoint);
        }
        from.is_some()
    });
    let from = from.unwrap();
    assert_eq!(socket_address(from).ip(), &GUEST_IPV4_ADDRESS);
    host.sockets
        .get_mut::<smoltcp::socket::udp::Socket>(host_udp)
        .send_slice(b"answer", from)
        .unwrap();
    pump(&test, &mut host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::READ))
    });
    let SocketOutcome::Completed(datagram) =
        receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert_eq!(datagram.data, b"answer");
    assert_eq!(datagram.source_address, host_address);
}

#[test]
fn a_datagram_that_cannot_wrap_around_the_send_queue_leaves_nothing_behind() {
    use smoltcp::socket::udp::{PacketBuffer, PacketMetadata, Socket};
    // A slot's worth fits, leaving too little room at the end for another.
    const SIZE: usize = udp::EXTERNAL_PAYLOAD / (udp::PACKETS + 1) + 1;
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let buffer = || PacketBuffer::new(vec![PacketMetadata::EMPTY; 64], vec![0; 256 * 1024]);
    let mut udp = Socket::new(buffer(), buffer());
    udp.bind(53).unwrap();
    let host_udp = host.sockets.add(udp);
    let mut received = Vec::new();
    let mut receive = |host: &mut Host| {
        let udp = host.sockets.get_mut::<Socket>(host_udp);
        while let Ok((data, _)) = udp.recv() {
            received.push(data.to_vec());
        }
        received.len()
    };
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    // Each datagram all of one byte, its own.
    let send = |byte: u8| {
        core_socket::send_to(
            &process,
            socket,
            &[byte; SIZE],
            SendFlags::NONE,
            Some(gateway),
        )
    };
    assert_eq!(send(0), Ok(SocketOutcome::Completed(SIZE)));
    pump(&test, &mut host, |host| receive(host) == 1);
    let mut accepted = vec![0];
    // The device takes none: the queue fills, its packet slots first.
    *wire.budget.lock() = Some(0);
    let mut byte = 1;
    while send(byte) == Ok(SocketOutcome::Completed(SIZE)) {
        accepted.push(byte);
        byte += 1;
    }
    assert_eq!(accepted.len(), 1 + udp::PACKETS);
    assert_eq!(send(byte), Err(BrokerError::WouldBlock));
    // One goes out, freeing a slot, and room at the start of the queue but
    // too little at its end: the next must wrap around, which takes a slot
    // too.
    *wire.budget.lock() = Some(1);
    test.provider.poll();
    assert_eq!(*wire.budget.lock(), Some(0));
    assert_eq!(send(byte), Err(BrokerError::WouldBlock));
    *wire.budget.lock() = None;
    pump(&test, &mut host, |host| receive(host) == accepted.len());
    byte += 1;
    assert_eq!(send(byte), Ok(SocketOutcome::Completed(SIZE)));
    accepted.push(byte);
    pump(&test, &mut host, |host| receive(host) == accepted.len());
    let accepted: Vec<Vec<u8>> = accepted.into_iter().map(|byte| vec![byte; SIZE]).collect();
    assert_eq!(received, accepted);
}

/// A UDP socket on the host at `port`.
fn host_udp(host: &mut Host, port: u16) -> smoltcp::iface::SocketHandle {
    use smoltcp::socket::udp::{PacketBuffer, PacketMetadata, Socket};
    let buffer = || PacketBuffer::new(vec![PacketMetadata::EMPTY; 16], vec![0; 1024 * 1024]);
    let mut udp = Socket::new(buffer(), buffer());
    udp.bind(port).unwrap();
    host.sockets.add(udp)
}

/// What the host's `socket` received, with the source ports.
fn host_received(host: &mut Host, socket: smoltcp::iface::SocketHandle) -> Vec<(u16, Vec<u8>)> {
    let udp = host.sockets.get_mut::<smoltcp::socket::udp::Socket>(socket);
    let mut received = Vec::new();
    while let Ok((data, meta)) = udp.recv() {
        received.push((meta.endpoint.port, data.to_vec()));
    }
    received
}

/// Sends `data` from the guest's `socket` to the host's `port`.
fn send_to_host(process: &BrokerProcess, socket: ObjectHandle, port: u16, data: &[u8]) {
    let host = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, port);
    assert_eq!(
        core_socket::send_to(process, socket, &data, SendFlags::NONE, Some(host)),
        Ok(SocketOutcome::Completed(data.len()))
    );
}

/// (identification, offset, more fragments) of each IPv4 packet to the host.
fn ipv4_to_host(wire: &Wire) -> Vec<(u16, u16, bool)> {
    use smoltcp::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet};
    wire.to_host
        .lock()
        .iter()
        .filter_map(|frame| {
            let ethernet = EthernetFrame::new_checked(&frame[..]).ok()?;
            (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
            let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
            Some((ip.ident(), ip.frag_offset(), ip.more_frags()))
        })
        .collect()
}

/// The IPv4 packets to the host, reassembled: protocol and payload.
fn packets_to_host(wire: &Wire) -> Vec<(smoltcp::wire::IpProtocol, Vec<u8>)> {
    use smoltcp::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet};
    let mut partial = alloc::collections::BTreeMap::<u16, Vec<u8>>::new();
    let mut packets = Vec::new();
    for frame in wire.to_host.lock().iter() {
        let ethernet = EthernetFrame::new_checked(&frame[..]).unwrap();
        if ethernet.ethertype() != EthernetProtocol::Ipv4 {
            continue;
        }
        let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
        assert!(ip.verify_checksum());
        let offset = usize::from(ip.frag_offset());
        let payload = partial.entry(ip.ident()).or_default();
        assert_eq!(
            payload.len(),
            offset,
            "fragments of {} out of order",
            ip.ident()
        );
        payload.extend_from_slice(ip.payload());
        if !ip.more_frags() {
            packets.push((ip.next_header(), partial.remove(&ip.ident()).unwrap()));
        }
    }
    assert!(
        partial.is_empty(),
        "packets part sent: {:?}",
        partial.keys()
    );
    packets
}

/// Checks that `packets` are one valid reply to [`echo_request`]`(len)`.
fn assert_echo_reply(packets: &[(smoltcp::wire::IpProtocol, Vec<u8>)], len: usize) {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr, IpProtocol as Protocol};
    let [(Protocol::Icmp, message)] = packets else {
        panic!("not one ICMP packet: {packets:?}");
    };
    let packet = Icmpv4Packet::new_checked(&message[..]).unwrap();
    assert!(packet.verify_checksum(), "echo reply with a bad checksum");
    let data = vec![0x42; len];
    assert_eq!(
        Icmpv4Repr::parse(&packet, &ChecksumCapabilities::default()).unwrap(),
        Icmpv4Repr::EchoReply {
            ident: 1,
            seq_no: 1,
            data: &data,
        }
    );
}

#[test]
fn oversized_datagrams_go_out_in_whole_runs_of_fragments() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let first = test.socket(&process, SocketType::Datagram);
    let second = test.socket(&process, SocketType::Datagram);
    send_to_host(&process, first, 53, b"hello");
    send_to_host(&process, second, 53, b"hello");
    let mut hellos = 0;
    pump(&test, &mut host, |host| {
        hellos += host_received(host, host_socket).len();
        hellos == 2
    });
    *wire.budget.lock() = Some(0);
    let datagrams = [
        (first, vec![1; 4000]),
        (first, vec![2; 100]),
        (second, vec![3; 4000]),
        (first, vec![4; 4000]),
    ];
    for (socket, data) in &datagrams {
        send_to_host(&process, *socket, 53, data);
    }
    *wire.budget.lock() = None;
    test.provider.poll();
    // No packet's fragments are interleaved with another's.
    let packets = ipv4_to_host(wire);
    assert_eq!(packets.len(), 3 + 1 + 3 + 3);
    let mut idents: Vec<u16> = packets
        .iter()
        .filter(|(_, offset, more)| *offset == 0 && *more)
        .map(|(ident, ..)| *ident)
        .collect();
    idents.dedup();
    assert_eq!(
        idents.len(),
        3,
        "fragmented packets sharing an identification"
    );
    let mut open = None;
    for (ident, offset, more) in packets {
        if offset == 0 {
            assert_eq!(open, None, "packet {ident} started inside another");
            open = more.then_some(ident);
        } else {
            assert_eq!(open, Some(ident), "fragment of packet {ident} out of place");
            if !more {
                open = None;
            }
        }
    }
    assert_eq!(open, None);
    let mut received = Vec::new();
    pump(&test, &mut host, |host| {
        received.extend(host_received(host, host_socket));
        received.len() == datagrams.len()
    });
    let mut by_socket = alloc::collections::BTreeMap::<u16, Vec<u8>>::new();
    for (port, data) in &received {
        by_socket.entry(*port).or_default().push(data[0]);
    }
    let mut by_socket: Vec<Vec<u8>> = by_socket.into_values().collect();
    by_socket.sort();
    assert_eq!(by_socket, [vec![1, 2, 4], vec![3]]);
    for (_, data) in &received {
        let (_, sent) = datagrams
            .iter()
            .find(|(_, sent)| sent[0] == data[0])
            .unwrap();
        assert_eq!(data, sent);
    }
}

#[test]
fn the_largest_datagram_goes_out_and_comes_back_whole() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let largest = MAX_UDP_DATAGRAM_SIZE as usize;
    let datagram: Vec<u8> = (0..largest)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    send_to_host(&process, socket, 53, &datagram);
    let mut received = Vec::new();
    pump(&test, &mut host, |host| {
        received.extend(host_received(host, host_socket));
        !received.is_empty()
    });
    let [(port, data)] = &received[..] else {
        panic!("received {} datagrams", received.len());
    };
    assert!(*data == datagram);
    let reply: Vec<u8> = datagram.iter().rev().copied().collect();
    host.sockets
        .get_mut::<smoltcp::socket::udp::Socket>(host_socket)
        .send_slice(&reply, IpEndpoint::new(GUEST_IPV4_ADDRESS.into(), *port))
        .unwrap();
    pump(&test, &mut host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::READ))
    });
    let SocketOutcome::Completed(received) =
        receive_data_from(&process, socket, largest, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert!(received.data == reply);
}

/// Frames of fragments of an IPv4 packet from the host to the guest.
fn fragments_to_guest(
    protocol: smoltcp::wire::IpProtocol,
    ident: u16,
    payload: &[u8],
) -> Vec<Vec<u8>> {
    frames_to_guest(protocol, ident, payload, 1480)
}

/// As [`fragments_to_guest`], `fragment` payload bytes each.
fn frames_to_guest(
    protocol: smoltcp::wire::IpProtocol,
    ident: u16,
    payload: &[u8],
    fragment: usize,
) -> Vec<Vec<u8>> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{EthernetFrame, EthernetProtocol, EthernetRepr, Ipv4Packet, Ipv4Repr};
    let count = payload.len().div_ceil(fragment);
    payload
        .chunks(fragment)
        .enumerate()
        .map(|(index, chunk)| {
            let mut frame = vec![0; ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + chunk.len()];
            let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
            EthernetRepr {
                src_addr: EthernetAddress([0x02, 0, 0, 0, 0, 0x01]),
                dst_addr: EthernetAddress(Wire::default().mac()),
                ethertype: EthernetProtocol::Ipv4,
            }
            .emit(&mut ethernet);
            let mut ip = Ipv4Packet::new_unchecked(ethernet.payload_mut());
            Ipv4Repr {
                src_addr: HOST_GATEWAY_IPV4_ADDRESS,
                dst_addr: GUEST_IPV4_ADDRESS,
                next_header: protocol,
                payload_len: chunk.len(),
                hop_limit: 64,
            }
            .emit(&mut ip, &ChecksumCapabilities::default());
            ip.set_ident(ident);
            ip.set_dont_frag(false);
            ip.set_more_frags(index + 1 < count);
            ip.set_frag_offset(u16::try_from(index * fragment).unwrap());
            ip.fill_checksum();
            ip.payload_mut().copy_from_slice(chunk);
            frame
        })
        .collect()
}

/// An ICMP echo request of `len` bytes of data.
fn echo_request(len: usize) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Icmpv4Packet, Icmpv4Repr};
    let data = vec![0x42; len];
    let request = Icmpv4Repr::EchoRequest {
        ident: 1,
        seq_no: 1,
        data: &data,
    };
    let mut message = vec![0; request.buffer_len()];
    request.emit(
        &mut Icmpv4Packet::new_unchecked(&mut message[..]),
        &ChecksumCapabilities::default(),
    );
    message
}

/// A UDP datagram, with its header, from the host to the guest.
fn udp_to_guest(port: u16, guest_port: u16, len: usize) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{UdpPacket, UdpRepr};
    let mut message = vec![0; UDP_HEADER_LEN + len];
    UdpRepr {
        src_port: port,
        dst_port: guest_port,
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut message[..]),
        &HOST_GATEWAY_IPV4_ADDRESS.into(),
        &GUEST_IPV4_ADDRESS.into(),
        len,
        |payload| payload.fill(0x24),
        &ChecksumCapabilities::default(),
    );
    message
}

/// Has the guest's `socket` contact the host's `port`; returns its port.
fn udp_socket_known_to_host(
    test: &Test,
    host: &mut Host,
    host_socket: smoltcp::iface::SocketHandle,
    process: &BrokerProcess,
    socket: ObjectHandle,
) -> u16 {
    send_to_host(process, socket, 53, b"hello");
    let mut received = Vec::new();
    pump(test, host, |host| {
        received.extend(host_received(host, host_socket));
        !received.is_empty()
    });
    received[0].0
}

#[test]
fn oversized_echo_requests_are_answered_whole() {
    use smoltcp::wire::IpProtocol as Protocol;
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    // After a longer packet, which must not affect the reply's checksum.
    send_to_host(&process, socket, 53, &[7; 8000]);
    wire.to_host.lock().clear();
    wire.to_guest.lock().extend(fragments_to_guest(
        Protocol::Icmp,
        0x77,
        &echo_request(4000),
    ));
    test.provider.poll();
    assert_echo_reply(&packets_to_host(wire), 4000);
    wire.to_host.lock().clear();
    // Unfragmented, but longer than a frame sent.
    let len = MAX_FRAME_SIZE - ETHERNET_HEADER_LEN - IPV4_HEADER_LEN - 8;
    let frames = frames_to_guest(Protocol::Icmp, 0x78, &echo_request(len), usize::MAX);
    assert_eq!(frames[0].len(), MAX_FRAME_SIZE);
    wire.to_guest.lock().extend(frames);
    test.provider.poll();
    assert_echo_reply(&packets_to_host(wire), len);
}

#[test]
fn a_fragmented_icmp_error_reaches_its_socket() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Icmpv4Packet, IpProtocol as Protocol, Ipv4Packet, Ipv4Repr};
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let host_address = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    assert!(matches!(
        core_socket::connect(&process, socket, host_address),
        Ok(SocketOutcome::Completed(_))
    ));
    let port = udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    // Port unreachable, quoting more than the raw socket held before, with
    // nonzero padding so that truncation breaks the checksum.
    let quote = ICMP_PACKETS * IPV4_MIN_MTU + 1000;
    let mut error = vec![0x5a; 8 + IPV4_HEADER_LEN + UDP_HEADER_LEN + quote];
    error[2..8].fill(0);
    error[0] = 3;
    error[1] = 3;
    Ipv4Repr {
        src_addr: GUEST_IPV4_ADDRESS,
        dst_addr: HOST_GATEWAY_IPV4_ADDRESS,
        next_header: Protocol::Udp,
        payload_len: UDP_HEADER_LEN + 5,
        hop_limit: 64,
    }
    .emit(
        &mut Ipv4Packet::new_unchecked(&mut error[8..8 + IPV4_HEADER_LEN]),
        &ChecksumCapabilities::default(),
    );
    let udp = &mut error[8 + IPV4_HEADER_LEN..];
    udp[..2].copy_from_slice(&port.to_be_bytes());
    udp[2..4].copy_from_slice(&53_u16.to_be_bytes());
    udp[4..6].copy_from_slice(&13_u16.to_be_bytes());
    Icmpv4Packet::new_unchecked(&mut error[..]).fill_checksum();
    wire.to_guest
        .lock()
        .extend(fragments_to_guest(Protocol::Icmp, 0x79, &error));
    pump(&test, &mut host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::ERROR))
    });
    assert_eq!(
        core_socket::take_error(&process, socket),
        Ok(Some(SocketError::ConnectionRefused))
    );
}

#[test]
fn syns_offer_no_segments_longer_than_a_frame_carries() {
    use smoltcp::wire::{EthernetFrame, EthernetProtocol, Ipv4Packet, TcpPacket, TcpRepr};
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    echo_connection(&test, &mut host);
    wire.to_host.lock().clear();
    let process = test.process();
    let socket = test.socket(&process, SocketType::Stream);
    assert_eq!(
        core_socket::connect(
            &process,
            socket,
            SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, ECHO_PORT),
        ),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    let frames = wire.to_host.lock().clone();
    let syn = frames
        .iter()
        .find_map(|frame| {
            let ethernet = EthernetFrame::new_checked(&frame[..]).ok()?;
            (ethernet.ethertype() == EthernetProtocol::Ipv4).then_some(())?;
            let ip = Ipv4Packet::new_checked(ethernet.payload()).ok()?;
            let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
            let repr = TcpRepr::parse(
                &tcp,
                &ip.src_addr().into(),
                &ip.dst_addr().into(),
                &smoltcp::phy::ChecksumCapabilities::default(),
            )
            .ok()?;
            tcp.syn().then_some(repr.max_seg_size)
        })
        .expect("a SYN");
    assert_eq!(syn, Some(1460));
}

#[test]
fn received_syns_offer_no_segments_longer_than_a_frame_carries() {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        IpProtocol as Protocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    };
    let syn = |mss: u16, corrupt: bool| {
        let tcp = TcpRepr {
            src_port: 80,
            dst_port: 49152,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1),
            ack_number: None,
            window_len: 1024,
            window_scale: None,
            max_seg_size: Some(mss),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let ip = Ipv4Repr {
            src_addr: HOST_GATEWAY_IPV4_ADDRESS,
            dst_addr: GUEST_IPV4_ADDRESS,
            next_header: Protocol::Tcp,
            payload_len: tcp.buffer_len(),
            hop_limit: 64,
        };
        let mut packet = vec![0; IPV4_HEADER_LEN + tcp.buffer_len()];
        let caps = ChecksumCapabilities::default();
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut packet[..]), &caps);
        tcp.emit(
            &mut TcpPacket::new_unchecked(&mut packet[IPV4_HEADER_LEN..]),
            &HOST_GATEWAY_IPV4_ADDRESS.into(),
            &GUEST_IPV4_ADDRESS.into(),
            &caps,
        );
        if corrupt {
            packet[IPV4_HEADER_LEN + 16] ^= 1;
        }
        packet
    };
    let offered = |packet: &[u8]| {
        let tcp = TcpPacket::new_checked(&packet[IPV4_HEADER_LEN..]).unwrap();
        TcpRepr::parse(
            &tcp,
            &HOST_GATEWAY_IPV4_ADDRESS.into(),
            &GUEST_IPV4_ADDRESS.into(),
            &ChecksumCapabilities::default(),
        )
        .ok()
        .and_then(|repr| repr.max_seg_size)
    };
    for (mss, clamped) in [(8960, 1460), (1460, 1460), (536, 536)] {
        let mut packet = syn(mss, false);
        device::clamp_mss(&mut packet, true, MTU);
        assert_eq!(offered(&packet), Some(clamped));
    }
    let mut packet = syn(8960, true);
    let before = packet.clone();
    device::clamp_mss(&mut packet, true, MTU);
    assert_eq!(packet, before);
}

#[test]
fn a_packet_held_is_dropped_once_none_of_it_goes_out_for_a_while() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    *wire.budget.lock() = Some(1);
    send_to_host(&process, socket, 53, &[7; 4000]);
    let holds = || {
        test.provider
            .0
            .stack
            .lock()
            .ethernet
            .as_ref()
            .unwrap()
            .1
            .holds_packet()
    };
    assert!(holds());
    let step = Duration::from_millis(500);
    for _ in 0..5 {
        test.clock.advance(step);
        test.provider.poll();
        assert!(holds());
    }
    test.clock.advance(step);
    test.provider.poll();
    assert!(!holds());
    let ran = test.clock.now();
    assert!(
        test.provider
            .next_deadline()
            .is_none_or(|deadline| deadline > ran + MIN_POLL_DELAY)
    );
}

#[test]
fn a_reply_to_fragment_while_a_packet_is_held_is_dropped_whole() {
    use smoltcp::wire::IpProtocol as Protocol;
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let port = udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    *wire.budget.lock() = Some(1);
    send_to_host(&process, socket, 53, &[7; 4000]);
    assert_eq!(wire.to_host.lock().len(), 1);
    wire.to_guest.lock().extend(fragments_to_guest(
        Protocol::Icmp,
        0x77,
        &echo_request(4000),
    ));
    test.provider.poll();
    assert!(wire.to_guest.lock().is_empty());
    assert_eq!(wire.to_host.lock().len(), 1);
    *wire.budget.lock() = None;
    test.provider.poll();
    let packets = packets_to_host(wire);
    let [(Protocol::Udp, datagram)] = &packets[..] else {
        panic!("not the datagram alone: {packets:?}");
    };
    assert_eq!(datagram.len(), UDP_HEADER_LEN + 4000);
    let mut received = Vec::new();
    pump(&test, &mut host, |host| {
        received.extend(host_received(host, host_socket));
        !received.is_empty()
    });
    assert_eq!(received, [(port, vec![7; 4000])]);
}

#[test]
fn datagrams_after_the_largest_in_one_run_arrive() {
    use smoltcp::wire::IpProtocol as Protocol;
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let port = udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    // The largest leaves 29 bytes in smoltcp's queue.
    let largest = MAX_UDP_DATAGRAM_SIZE as usize;
    let mut frames = fragments_to_guest(Protocol::Udp, 1, &udp_to_guest(53, port, largest));
    frames.extend(frames_to_guest(
        Protocol::Udp,
        2,
        &udp_to_guest(53, port, 100),
        usize::MAX,
    ));
    assert!(frames.len() <= MAX_FRAMES_PER_RUN);
    wire.to_guest.lock().extend(frames);
    test.provider.poll();
    assert!(wire.to_guest.lock().is_empty());
    for len in [largest, 100] {
        let SocketOutcome::Completed(datagram) =
            receive_data_from(&process, socket, largest, ReceiveFromFlags::NONE).unwrap()
        else {
            panic!("receive failed");
        };
        assert_eq!(datagram.data.len(), len);
    }
}

#[test]
fn fragments_to_other_hosts_are_not_reassembled() {
    use smoltcp::wire::IpProtocol as Protocol;
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let port = udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    let elsewhere = |mut frame: Vec<u8>| {
        frame[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x99]);
        frame
    };
    let datagram = udp_to_guest(53, port, 4000);
    let mut frames = Vec::new();
    for ident in 0..u16::try_from(reassembly::MAX_PACKETS).unwrap() {
        frames.push(elsewhere(
            fragments_to_guest(Protocol::Udp, 100 + ident, &datagram).swap_remove(0),
        ));
    }
    let mut garbled = datagram.clone();
    garbled[1480..2960].fill(0xee);
    frames.push(elsewhere(
        fragments_to_guest(Protocol::Udp, 1, &garbled).swap_remove(1),
    ));
    frames.extend(fragments_to_guest(Protocol::Udp, 1, &datagram));
    wire.to_guest.lock().extend(frames);
    test.provider.poll();
    let SocketOutcome::Completed(received) =
        receive_data_from(&process, socket, 8000, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert!(received.data == datagram[UDP_HEADER_LEN..]);
}

#[test]
fn incomplete_packets_beyond_the_limit_do_not_stop_reassembly() {
    use smoltcp::wire::IpProtocol as Protocol;
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let port = udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    let datagram = udp_to_guest(53, port, 4000);
    for ident in 0..u16::try_from(reassembly::MAX_PACKETS).unwrap() {
        wire.to_guest
            .lock()
            .push_back(fragments_to_guest(Protocol::Udp, 100 + ident, &datagram).swap_remove(0));
        test.provider.poll();
    }
    wire.to_guest
        .lock()
        .extend(fragments_to_guest(Protocol::Udp, 1, &datagram));
    test.provider.poll();
    let SocketOutcome::Completed(received) =
        receive_data_from(&process, socket, 8000, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert!(received.data == datagram[UDP_HEADER_LEN..]);
}

#[test]
fn a_packet_part_reassembled_is_dropped_on_time_though_no_more_comes() {
    use smoltcp::wire::IpProtocol as Protocol;
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    test.provider.poll();
    assert_eq!(test.provider.next_deadline(), None);
    let fragments = fragments_to_guest(Protocol::Udp, 1, &udp_to_guest(53, 9, 4000));
    wire.to_guest.lock().push_back(fragments[0].clone());
    test.provider.poll();
    let arrived = test.clock.now();
    let timeout = Duration::from_micros(reassembly::TIMEOUT.total_micros());
    assert_eq!(test.provider.next_deadline(), Some(arrived + timeout));
    test.clock.advance(timeout);
    test.provider.poll();
    assert_eq!(test.provider.next_deadline(), None);
}

#[test]
fn an_unanswered_external_connection_times_out() {
    let wire: &'static Wire = Box::leak(Box::default());
    wire.cut.store(true, Ordering::Relaxed);
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&process, socket, address([192, 0, 2, 1], 80)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    for _ in 0..200 {
        test.clock.advance(Duration::from_secs(1));
        test.provider.poll();
        // The stack asks to run again while it is connecting.
        assert!(test.provider.next_deadline().is_some());
        if test.published(socket) == Some(ReadinessFlags::ERROR) {
            break;
        }
    }
    assert_eq!(
        core_socket::status(&process, socket).unwrap().status,
        SocketConnectionStatus::Failed(SocketError::TimedOut)
    );
}

/// A listening socket on `address`, in a new process.
fn listener(
    test: &Test,
    address: SocketAddrV4,
    backlog: u32,
) -> (Arc<BrokerProcess>, ObjectHandle) {
    let server = test.process();
    let listener = test.socket(&server, SocketType::Stream);
    assert_eq!(
        core_socket::bind(&server, listener, address),
        Ok(SocketOutcome::Completed(address))
    );
    assert_eq!(
        core_socket::listen(&server, listener, backlog),
        Ok(SocketOutcome::Completed(address))
    );
    (server, listener)
}

/// The connecting process of each guest connection queued at a listener.
fn queued_connectors(test: &Test) -> Vec<Option<ProcessKey>> {
    let stack = test.provider.0.stack.lock();
    stack
        .entries
        .values()
        .flat_map(|entry| match &entry.kind {
            Kind::Tcp(tcp) => tcp.queued().map(|queued| queued.process).collect(),
            Kind::Udp(_) => Vec::new(),
        })
        .collect()
}

/// A new TCP socket in `process`, if the limits allow it.
fn try_socket(test: &Test, process: &BrokerProcess) -> BrokerResult<ObjectHandle> {
    core_socket::create(
        process,
        CreateSocketRequest {
            address_family: AddressFamily::Ipv4,
            socket_type: SocketType::Stream,
            protocol: IpProtocol::Tcp,
            flags: FileOpenFlags::NONE,
        },
        test.sink.clone(),
    )
}

#[test]
fn unaccepted_guest_connections_count_against_the_connecting_process() {
    let test = Test::with_limits(None, &BrokerCoreLimits::new_with_all_limits(4096, 0, 64, 4));
    let (server, listener) = listener(&test, address([0, 0, 0, 0], 8080), 4096);
    let client = test.process();
    let destination = address([127, 0, 0, 1], 8080);
    // Until accepted, a connection costs its process two sockets: two fill
    // the client's four.
    for _ in 0..2 {
        let socket = test.socket(&client, SocketType::Stream);
        assert_eq!(
            core_socket::connect(&client, socket, destination),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
        );
    }
    // As on the userland broker, they count when creating a socket too.
    assert_eq!(
        try_socket(&test, &client).map(|_| ()),
        Err(BrokerError::ResourceExhausted)
    );
    // Accepted, they are the server's.
    for _ in 0..2 {
        let SocketOutcome::Completed(_) =
            core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
        else {
            panic!("accept failed");
        };
    }
    let third = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, third, destination),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
}

#[test]
fn an_unaccepted_guest_connection_outlives_its_connecting_process() {
    let test = Test::new(None);
    let (server, listener) = listener(&test, address([0, 0, 0, 0], 8080), 8);
    let client = test.process();
    let socket = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, socket, address([127, 0, 0, 1], 8080)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(
        core_socket::send(&client, socket, b"data", SendFlags::NONE),
        Ok(SocketOutcome::Completed(4))
    );
    assert_eq!(queued_connectors(&test), [Some(client.key())]);
    // As on Linux (the userland broker discards it), it stays queued,
    // charged to no process: the process's accounts are gone.
    client.cleanup(true);
    assert_eq!(queued_connectors(&test), [None]);
    let SocketOutcome::Completed(accepted) =
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
    else {
        panic!("accept failed");
    };
    assert_eq!(receive(&server, accepted.handle, 8), received(b"data"));
    assert_eq!(receive(&server, accepted.handle, 8), END);
}

#[test]
fn orphaned_guest_connections_count_until_their_listener_closes() {
    let test = Test::with_limits(None, &BrokerCoreLimits::new_with_all_limits(4096, 0, 4, 64));
    let (server, listener) = listener(&test, address([0, 0, 0, 0], 8080), 8);
    for _ in 0..2 {
        let client = test.process();
        let socket = test.socket(&client, SocketType::Stream);
        assert_eq!(
            core_socket::connect(&client, socket, address([127, 0, 0, 1], 8080)),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
        );
        assert_eq!(
            core_socket::send(&client, socket, b"data", SendFlags::NONE),
            Ok(SocketOutcome::Completed(4))
        );
        client.cleanup(true);
    }
    assert_eq!(queued_connectors(&test), [None, None]);
    // With the listener, they leave room for one more socket of the four.
    let other = test.process();
    let _ = test.socket(&other, SocketType::Stream);
    assert_eq!(
        try_socket(&test, &other).map(|_| ()),
        Err(BrokerError::ResourceExhausted)
    );
    // Closing the listener frees them, and what they held.
    server.close_object_reference(listener).unwrap();
    {
        let stack = test.provider.0.stack.lock();
        assert!(stack.sockets.pairs.is_empty());
        assert_eq!(stack.sockets.queued, 0);
    }
    assert!(try_socket(&test, &other).is_ok());
}

#[test]
fn accepting_beyond_the_listeners_process_limit_fails() {
    let test = Test::with_limits(None, &BrokerCoreLimits::new_with_all_limits(4096, 0, 64, 2));
    let (server, listener) = listener(&test, address([0, 0, 0, 0], 8080), 8);
    let client = test.process();
    let destination = address([127, 0, 0, 1], 8080);
    let socket = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, socket, destination),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    // The listener and its first accepted connection fill the server's two.
    let SocketOutcome::Completed(accepted) =
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
    else {
        panic!("accept failed");
    };
    client.close_object_reference(socket).unwrap();
    let socket = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, socket, destination),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    // As on the userland broker; the connection waits.
    assert_eq!(
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).map(|_| ()),
        Err(BrokerError::ResourceExhausted)
    );
    server.close_object_reference(accepted.handle).unwrap();
    let SocketOutcome::Completed(_) =
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
    else {
        panic!("accept failed");
    };
}

#[test]
fn an_aborted_socket_that_cannot_send_its_reset_is_reaped() {
    let wire: &'static Wire = Box::leak(Box::default());
    wire.cut.store(true, Ordering::Relaxed);
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&process, socket, address([10, 0, 2, 77], 80)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    // Retired while connecting: aborted, with a reset that never resolves
    // its neighbor.
    process.close_object_reference(socket).unwrap();
    assert_eq!(test.provider.0.stack.lock().closing.len(), 1);
    test.clock.advance(CLOSE_TIMEOUT + Duration::from_secs(1));
    test.provider.poll();
    let stack = test.provider.0.stack.lock();
    assert!(stack.closing.is_empty());
    let tcp_sockets = stack
        .sockets
        .set
        .iter()
        .filter(|(_, socket)| tcp::Socket::downcast(socket).is_some())
        .count();
    assert_eq!(tcp_sockets, 0);
}

#[test]
fn retired_connections_finishing_are_bounded() {
    let wire: &'static Wire = Box::leak(Box::default());
    // Nothing answers: the connections' resets wait for their neighbor.
    wire.cut.store(true, Ordering::Relaxed);
    let test = Test::new(Some(wire));
    let client = test.process();
    for _ in 0..MAX_CLOSING + 8 {
        let socket = test.socket(&client, SocketType::Stream);
        assert_eq!(
            core_socket::connect(&client, socket, address([10, 0, 2, 77], 80)),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
        );
        client.close_object_reference(socket).unwrap();
    }
    // Those beyond it are reset, and gone once that is sent.
    test.provider.0.run(|_| ());
    assert!(test.provider.0.stack.lock().closing.len() <= MAX_CLOSING);
}

#[test]
fn a_network_deadline_comes_due_without_running_the_stack() {
    let wire: &'static Wire = Box::leak(Box::new(Wire {
        polled: true,
        ..Wire::default()
    }));
    wire.cut.store(true, Ordering::Relaxed);
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&process, socket, address([192, 0, 2, 1], 80)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    // A caller compares the deadline with its own reading of the clock,
    // taken before asking: once that passes it, it stays passed.
    let deadline = test.provider.next_deadline().unwrap();
    assert!(deadline > test.clock.now());
    test.clock
        .advance(deadline.checked_sub(test.clock.now()).unwrap());
    let observed = test.clock.now();
    test.clock.advance(Duration::from_micros(10));
    assert!(test.provider.next_deadline().unwrap() <= observed);
    // Running the stack moves it on: a polled link, to its interval.
    test.provider.poll();
    let ran = test.clock.now();
    assert_eq!(test.provider.next_deadline(), Some(ran + POLL_INTERVAL));
    test.clock.advance(2 * POLL_INTERVAL);
    assert_eq!(test.provider.next_deadline(), Some(ran + POLL_INTERVAL));
}

#[test]
fn udp_waits_for_payload_room_and_is_woken_when_it_frees() {
    let wire: &'static Wire = Box::leak(Box::default());
    // Until the gateway answers ARP, datagrams wait in the queue.
    wire.cut.store(true, Ordering::Relaxed);
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let destination = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 9);
    let datagram = vec![0; 8 * 1024];
    let mut sent = 0;
    loop {
        match core_socket::send_to(
            &process,
            socket,
            &datagram,
            SendFlags::NONE,
            Some(destination),
        ) {
            Ok(SocketOutcome::Completed(_)) => sent += 1,
            Err(BrokerError::WouldBlock) => break,
            other => panic!("send: {other:?}"),
        }
    }
    // The payload buffer filled before the packet slots did.
    assert!(sent < super::udp::PACKETS);
    assert!(
        !test
            .published(socket)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );

    wire.cut.store(false, Ordering::Relaxed);
    pump(&test, &mut host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::WRITE))
    });
    assert_eq!(
        core_socket::send_to(
            &process,
            socket,
            &datagram,
            SendFlags::NONE,
            Some(destination)
        ),
        Ok(SocketOutcome::Completed(datagram.len()))
    );
}

#[test]
fn a_peeked_datagram_is_the_next_received() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let mut udp = smoltcp::socket::udp::Socket::new(
        smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
            vec![0; 4096],
        ),
        smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
            vec![0; 4096],
        ),
    );
    udp.bind(53).unwrap();
    let host_udp = host.sockets.add(udp);

    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 5000);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    // An answer to the guest's query.
    let server = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    assert_eq!(
        core_socket::send_to(&process, socket, b"query", SendFlags::NONE, Some(server)),
        Ok(SocketOutcome::Completed(5))
    );
    host.sockets
        .get_mut::<smoltcp::socket::udp::Socket>(host_udp)
        .send_slice(b"external", (GUEST_IPV4_ADDRESS, 5000))
        .unwrap();
    pump(&test, &mut host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::READ))
    });
    let receive = |flags| match receive_data_from(&process, socket, 100, flags).unwrap() {
        SocketOutcome::Completed(datagram) => datagram.data,
        SocketOutcome::Failed(error) => panic!("receive: {error:?}"),
    };
    assert_eq!(receive(ReceiveFromFlags::PEEK), b"external");

    // A guest datagram arriving meanwhile waits its turn.
    let sender = test.socket(&process, SocketType::Datagram);
    assert_eq!(
        core_socket::send_to(
            &process,
            sender,
            b"guest",
            SendFlags::NONE,
            Some(address([127, 0, 0, 1], 5000))
        ),
        Ok(SocketOutcome::Completed(5))
    );
    assert_eq!(receive(ReceiveFromFlags::NONE), b"external");
    assert_eq!(receive(ReceiveFromFlags::NONE), b"guest");
}

#[test]
fn a_run_takes_a_bounded_number_of_frames() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    test.provider.poll();
    // Frames to the guest that it drops (an unknown EtherType): as many as
    // a flood might bring.
    let mut frame = vec![0; 60];
    frame[..6].copy_from_slice(&wire.mac());
    frame[12..14].copy_from_slice(&0x88b5_u16.to_be_bytes());
    let flood = 3 * MAX_FRAMES_PER_RUN + 10;
    wire.to_guest
        .lock()
        .extend(core::iter::repeat_n(frame, flood));
    test.clock.advance(Duration::from_millis(5));
    test.provider.poll();
    assert_eq!(wire.to_guest.lock().len(), flood - MAX_FRAMES_PER_RUN);
    // The rest are due at the earliest next run.
    let ran = test.clock.now();
    assert_eq!(test.provider.next_deadline(), Some(ran + MIN_POLL_DELAY));
    test.clock.advance(MIN_POLL_DELAY);
    test.provider.poll();
    assert_eq!(wire.to_guest.lock().len(), flood - 2 * MAX_FRAMES_PER_RUN);
}

#[test]
fn what_the_link_has_no_room_for_is_due_at_the_next_run() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    *wire.budget.lock() = Some(1);
    send_to_host(&process, socket, 53, &[7; 4000]);
    assert!(!wire.to_host.lock().is_empty());
    let ran = test.clock.now();
    for _ in 0..3 {
        assert_eq!(test.provider.next_deadline(), Some(ran + MIN_POLL_DELAY));
        test.clock.advance(MIN_POLL_DELAY);
    }
}

#[test]
fn a_lingering_closed_connection_is_reaped_on_time() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    // The host never closes: FIN-WAIT-2, with no timer.
    process.close_object_reference(socket).unwrap();
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    assert_eq!(test.provider.0.stack.lock().closing.len(), 1);
    let deadline = test.provider.next_deadline().unwrap();
    assert!(deadline <= test.clock.now() + CLOSE_TIMEOUT);
    test.clock
        .advance(deadline.checked_sub(test.clock.now()).unwrap());
    test.provider.poll();
    assert!(test.provider.0.stack.lock().closing.is_empty());
}

#[test]
fn a_connection_beyond_the_backlog_is_refused() {
    let test = Test::new(None);
    let (server, listener) = listener(&test, address([0, 0, 0, 0], 8080), 1);
    let client = test.process();
    let destination = address([127, 0, 0, 1], 8080);
    let first = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, first, destination),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    // As on the userland broker.
    let full = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, full, destination),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    // Room again.
    let SocketOutcome::Completed(_) =
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
    else {
        panic!("accept failed");
    };
    let next = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, next, destination),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
}

#[test]
fn a_guest_datagram_to_no_socket_is_refused() {
    let test = Test::new(None);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let closed = address([127, 0, 0, 1], 9);
    // As on the userland broker: at once, connected or not.
    assert_eq!(
        core_socket::send_to(&process, socket, b"x", SendFlags::NONE, Some(closed)),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(
        core_socket::connect(&process, socket, closed),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
}

#[test]
fn a_connected_udp_socket_keeps_its_peers_datagram_from_a_burst() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let udp = |port| {
        let buffer = || {
            smoltcp::socket::udp::PacketBuffer::new(
                vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 64],
                vec![0; 16 * 1024],
            )
        };
        let mut socket = smoltcp::socket::udp::Socket::new(buffer(), buffer());
        socket.bind(port).unwrap();
        socket
    };
    let peer = host.sockets.add(udp(7000));
    let stranger = host.sockets.add(udp(53));

    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let peer_address = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 7000);
    assert_eq!(
        core_socket::connect(&process, socket, peer_address),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    // Resolves the neighbors both ways.
    assert_eq!(
        core_socket::send_to(&process, socket, b"hello", SendFlags::NONE, None),
        Ok(SocketOutcome::Completed(5))
    );
    pump(&test, &mut host, |host| {
        host.sockets
            .get_mut::<smoltcp::socket::udp::Socket>(peer)
            .recv()
            .is_ok()
    });
    let guest = core_socket::status(&process, socket)
        .unwrap()
        .local_address
        .unwrap();

    // More strangers' datagrams than a smoltcp queue holds, then the peer's,
    // all arriving in one run.
    for _ in 0..40 {
        host.sockets
            .get_mut::<smoltcp::socket::udp::Socket>(stranger)
            .send_slice(b"junk", guest)
            .unwrap();
    }
    // The host sends one datagram per socket per run.
    for _ in 0..40 {
        host.poll(&test.clock);
    }
    host.sockets
        .get_mut::<smoltcp::socket::udp::Socket>(peer)
        .send_slice(b"reply", guest)
        .unwrap();
    host.poll(&test.clock);
    assert_eq!(wire.to_guest.lock().len(), 41);
    test.provider.poll();
    let SocketOutcome::Completed(datagram) =
        receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert_eq!(datagram.data, b"reply");
}

/// An ICMP "destination unreachable" with `code` about a UDP datagram from
/// `source` to `destination`, quoting its headers only, from the gateway
/// to the guest.
fn unreachable(code: u8, source: SocketAddrV4, destination: SocketAddrV4) -> Vec<u8> {
    use smoltcp::wire::{Icmpv4Packet, Ipv4Packet};
    let mut packet = vec![0; 20 + 8 + 20 + 8];
    let mut ip = Ipv4Packet::new_unchecked(&mut packet);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(56);
    ip.set_hop_limit(64);
    ip.set_next_header(smoltcp::wire::IpProtocol::Icmp);
    ip.set_src_addr(HOST_GATEWAY_IPV4_ADDRESS);
    ip.set_dst_addr(GUEST_IPV4_ADDRESS);
    ip.fill_checksum();
    let icmp = &mut packet[20..];
    icmp[0] = 3;
    icmp[1] = code;
    let mut quoted = Ipv4Packet::new_unchecked(&mut icmp[8..]);
    quoted.set_version(4);
    quoted.set_header_len(20);
    // The datagram was longer than what is quoted.
    quoted.set_total_len(1028);
    quoted.set_next_header(smoltcp::wire::IpProtocol::Udp);
    quoted.set_src_addr(*source.ip());
    quoted.set_dst_addr(*destination.ip());
    let udp = &mut icmp[28..];
    udp[..2].copy_from_slice(&source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&destination.port().to_be_bytes());
    Icmpv4Packet::new_unchecked(&mut packet[20..]).fill_checksum();
    packet
}

#[test]
fn only_errors_linux_reports_reach_udp_sockets() {
    let source = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000);
    let destination = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 9);
    let error = |code| udp_error(&unreachable(code, source, destination));
    assert_eq!(
        error(3),
        Some((source, destination, SocketError::ConnectionRefused))
    );
    assert_eq!(
        error(10),
        Some((source, destination, SocketError::HostUnreachable))
    );
    // Soft: network and host unreachable, fragmentation needed.
    for code in [0, 1, 4] {
        assert_eq!(error(code), None, "code {code}");
    }
}

/// A connection to the host's echo server, established.
fn echo_connection(test: &Test, host: &mut Host) -> (Arc<BrokerProcess>, ObjectHandle) {
    let process = test.process();
    let socket = test.socket(&process, SocketType::Stream);
    let echo = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, ECHO_PORT);
    assert_eq!(
        core_socket::connect(&process, socket, echo),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    pump(test, host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::WRITE))
    });
    (process, socket)
}

/// Runs both stacks for `duration`, `step` at a time.
fn run_for(test: &Test, host: &mut Host, duration: Duration, step: Duration) {
    let mut elapsed = Duration::ZERO;
    while elapsed < duration {
        test.clock.advance(step);
        elapsed += step;
        test.provider.poll();
        host.poll(&test.clock);
    }
}

#[test]
fn unacknowledged_data_to_a_dead_peer_times_out() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    // The host goes away.
    wire.cut.store(true, Ordering::Relaxed);
    assert_eq!(
        core_socket::send(&process, socket, b"hello?", SendFlags::NONE),
        Ok(SocketOutcome::Completed(6))
    );
    run_for(
        &test,
        &mut host,
        Duration::from_mins(15),
        Duration::from_secs(5),
    );
    assert!(
        !test
            .published(socket)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    );
    run_for(
        &test,
        &mut host,
        Duration::from_mins(1),
        Duration::from_secs(5),
    );
    assert!(
        test.published(socket)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    );
    // As on Linux: the error once, then the end of the stream.
    assert_eq!(
        receive(&process, socket, 8),
        Ok(SocketOutcome::Failed(SocketError::TimedOut))
    );
    assert_eq!(receive(&process, socket, 8), END);
}

#[test]
fn an_idle_connection_does_not_time_out() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    // Nothing to send: even a peer gone silent is no reason to end it.
    wire.cut.store(true, Ordering::Relaxed);
    run_for(
        &test,
        &mut host,
        Duration::from_hours(1),
        Duration::from_secs(30),
    );
    assert!(
        !test
            .published(socket)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    );
    // A FIN to acknowledge arms the timeout, after the silence; the host
    // acknowledges it, and the connection lives on.
    wire.cut.store(false, Ordering::Relaxed);
    assert_eq!(
        core_socket::shutdown(&process, socket, ShutdownMode::Write),
        Ok(SocketOutcome::Completed(()))
    );
    run_for(
        &test,
        &mut host,
        Duration::from_secs(10),
        Duration::from_secs(1),
    );
    assert_eq!(
        receive(&process, socket, 8).map(|_| ()),
        Err(BrokerError::WouldBlock)
    );
    // Nor does TIME-WAIT ending, with keep-alive on, time it out.
    core_socket::set_option(
        &process,
        socket,
        litebox_broker_protocol::socket::SocketOptionValue::KeepAlive(true),
    )
    .unwrap();
    host.close_echo(b"");
    run_for(
        &test,
        &mut host,
        Duration::from_mins(1),
        Duration::from_millis(100),
    );
    assert_eq!(receive(&process, socket, 8), END);
}

#[test]
fn the_last_bytes_before_a_peers_close_are_received_whole() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    host.close_echo(b"last");
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    // One receive takes them all, leaving the stream's end.
    assert_eq!(receive(&process, socket, 8), received(b"last"));
    assert_eq!(receive(&process, socket, 8), END);
}

#[test]
fn a_peer_with_a_closed_window_that_answers_keeps_the_connection() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    // The host stops reading; the guest fills its window and more.
    host.paused = true;
    let chunk = vec![7; 32 * 1024];
    let mut sent = 0;
    for _ in 0..1000 {
        match core_socket::send(&process, socket, &chunk, SendFlags::NONE) {
            Ok(SocketOutcome::Completed(n)) => sent += n,
            Err(BrokerError::WouldBlock) => {}
            other => panic!("send: {other:?}"),
        }
        test.clock.advance(Duration::from_millis(10));
        test.provider.poll();
        host.poll(&test.clock);
    }
    // More than the host's window: the rest waits.
    assert!(sent > 64 * 1024, "sent {sent}");
    assert!(
        !test
            .published(socket)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
    // Well past the timeout, with the window still closed.
    run_for(
        &test,
        &mut host,
        Duration::from_secs(2000),
        Duration::from_secs(5),
    );
    assert!(
        !test
            .published(socket)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    );
    // The host reads again: everything gets through.
    host.paused = false;
    let mut echoed = 0;
    pump(&test, &mut host, |_| {
        if let Ok(SocketOutcome::Completed(StreamData::Received(data))) =
            receive(&process, socket, 32 * 1024)
        {
            echoed += data.len();
        }
        echoed == sent
    });
}

/// A UDP datagram from `source` to `destination` on the link, as the host
/// would send it to the guest, with valid checksums.
fn udp_frame(
    wire: &Wire,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: &[u8],
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        EthernetFrame, EthernetProtocol, EthernetRepr, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
    };
    let udp_len = 8 + payload.len();
    let mut frame = vec![0; 14 + 20 + udp_len];
    EthernetRepr {
        src_addr: EthernetAddress([0x02, 0, 0, 0, 0, 0x01]),
        dst_addr: EthernetAddress(wire.mac()),
        ethertype: EthernetProtocol::Ipv4,
    }
    .emit(&mut EthernetFrame::new_unchecked(&mut frame));
    let caps = ChecksumCapabilities::default();
    Ipv4Repr {
        src_addr: *source.ip(),
        dst_addr: *destination.ip(),
        next_header: smoltcp::wire::IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    }
    .emit(&mut Ipv4Packet::new_unchecked(&mut frame[14..]), &caps);
    UdpRepr {
        src_port: source.port(),
        dst_port: destination.port(),
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut frame[34..]),
        &(*source.ip()).into(),
        &(*destination.ip()).into(),
        payload.len(),
        |buffer| buffer.copy_from_slice(payload),
        &caps,
    );
    frame
}

#[test]
fn martian_sources_from_the_link_reach_no_socket() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 5000);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000);
    let receive = || receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE);
    // Control: a datagram from the gateway, which the socket sent to, gets through.
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 6000);
    assert_eq!(
        core_socket::send_to(&process, socket, b"query", SendFlags::NONE, Some(gateway)),
        Ok(SocketOutcome::Completed(5))
    );
    wire.to_guest
        .lock()
        .push_back(udp_frame(wire, gateway, guest, b"real"));
    test.provider.poll();
    assert!(
        matches!(receive(), Ok(SocketOutcome::Completed(datagram)) if datagram.data == b"real")
    );
    // Connected to a loopback peer, it must not take the link's word for it,
    // nor anyone's claiming to be the guest, or in 0/8.
    let peer = address([127, 0, 0, 1], 6000);
    let peer_socket = test.socket(&process, SocketType::Datagram);
    assert_eq!(
        core_socket::bind(&process, peer_socket, peer),
        Ok(SocketOutcome::Completed(peer))
    );
    assert_eq!(
        core_socket::connect(&process, socket, peer),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    for source in [
        peer,
        SocketAddrV4::new(GUEST_IPV4_ADDRESS, 6000),
        address([0, 0, 0, 1], 6000),
    ] {
        wire.to_guest
            .lock()
            .push_back(udp_frame(wire, source, guest, b"forged"));
    }
    // Nor anything addressed to loopback.
    wire.to_guest.lock().push_back(udp_frame(
        wire,
        SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 6000),
        address([127, 0, 0, 1], 5000),
        b"forged",
    ));
    test.provider.poll();
    assert!(wire.to_guest.lock().is_empty());
    assert_eq!(receive().map(|_| ()), Err(BrokerError::WouldBlock));
}

#[test]
fn dropped_frames_count_against_a_runs_budget() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    // Longer than any frame the stack takes.
    let oversized = vec![0; MAX_FRAME_SIZE + 1];
    wire.to_guest
        .lock()
        .extend(core::iter::repeat_n(oversized, 3 * MAX_FRAMES_PER_RUN));
    test.provider.poll();
    assert_eq!(wire.to_guest.lock().len(), 2 * MAX_FRAMES_PER_RUN);
}

#[test]
fn sockets_beyond_the_memory_budget_fail_instead_of_panicking() {
    let wire: &'static Wire = Box::leak(Box::default());
    // Nothing answers: the connections wait, with their buffers.
    wire.cut.store(true, Ordering::Relaxed);
    let test = Test::new(Some(wire));
    let mut sockets = Vec::new();
    let failure = loop {
        // Each process has at most 256 sockets.
        let process = test.process();
        let mut result = None;
        for _ in 0..200 {
            let socket = test.socket(&process, SocketType::Stream);
            match core_socket::connect(&process, socket, address([10, 0, 2, 77], 80)) {
                Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting)) => {
                    sockets.push((process.clone(), socket));
                }
                other => {
                    result = Some(other);
                    break;
                }
            }
        }
        if let Some(result) = result {
            break result;
        }
    };
    assert_eq!(failure, Err(BrokerError::OutOfMemory));
    assert!(test.provider.0.stack.lock().sockets.room() < MAX_BUFFER_BYTES / 100);
    // A UDP socket reaching beyond the guest needs buffers too: what room
    // is left fits a few at most.
    let process = test.process();
    let mut port = 5000;
    let udp = loop {
        assert!(port < 5004);
        let udp = test.socket(&process, SocketType::Datagram);
        match core_socket::bind(&process, udp, address([0, 0, 0, 0], port)) {
            Ok(_) => port += 1,
            failure => {
                assert_eq!(failure, Err(BrokerError::OutOfMemory));
                break udp;
            }
        }
    };
    // Closing sockets frees room, once their connections end.
    for (process, socket) in sockets.drain(..8) {
        process.close_object_reference(socket).unwrap();
    }
    test.clock.advance(CLOSE_TIMEOUT + Duration::from_secs(1));
    test.provider.poll();
    let bound = address([0, 0, 0, 0], port);
    assert_eq!(
        core_socket::bind(&process, udp, bound),
        Ok(SocketOutcome::Completed(bound))
    );
}

#[test]
fn reaping_wakes_waiting_datagram_readers() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let (process, connection) = echo_connection(&test, &mut host);
    let socket = test.socket(&process, SocketType::Datagram);
    let port = udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    // Only reaping the TCP connection can free room.
    {
        let mut stack = test.provider.0.stack.lock();
        let room = stack.sockets.room();
        stack.sockets.queued += room;
    }
    host.sockets
        .get_mut::<smoltcp::socket::udp::Socket>(host_socket)
        .send_slice(b"late", (GUEST_IPV4_ADDRESS, port))
        .unwrap();
    host.poll(&test.clock);
    test.provider.poll();
    assert!(
        !test
            .published(socket)
            .unwrap()
            .contains(ReadinessFlags::READ)
    );
    process.close_object_reference(connection).unwrap();
    test.clock.advance(CLOSE_TIMEOUT);
    test.provider.poll();
    assert!(
        test.published(socket)
            .unwrap()
            .contains(ReadinessFlags::READ)
    );
}

#[test]
fn a_run_sends_more_than_one_segment_per_connection() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    host.poll(&test.clock);
    wire.to_host.lock().clear();
    // 32 KiB, within the host's window: several segments, in this one run.
    assert_eq!(
        core_socket::send(&process, socket, &vec![1; 32 * 1024], SendFlags::NONE),
        Ok(SocketOutcome::Completed(32 * 1024))
    );
    let segments = wire.to_host.lock().len();
    assert!(segments > 10, "{segments} frames");
}

#[test]
fn a_full_guest_connection_is_writable_again_once_most_of_it_drains() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    let chunk = vec![1; 32 * 1024];
    while let Ok(SocketOutcome::Completed(_)) =
        core_socket::send(&pair.client, pair.connector, &chunk, SendFlags::NONE)
    {}
    assert!(
        !test
            .published(pair.connector)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
    let capacity = super::socket_pair::CAPACITY;
    let mut left = capacity;
    let mut drain_to = |rest: usize| {
        while left > rest {
            let SocketOutcome::Completed(StreamData::Received(data)) =
                receive(&pair.server, pair.accepted, (left - rest).min(32 * 1024)).unwrap()
            else {
                panic!("receive failed");
            };
            left -= data.len();
        }
    };
    // Half of it read: not yet writable, as an `AF_UNIX` socket on Linux.
    drain_to(capacity / 2);
    assert!(
        !test
            .published(pair.connector)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
    // Three quarters: writable.
    drain_to(capacity / 4);
    assert!(
        test.published(pair.connector)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
}

/// Runs of the stack publish what they found before its lock is released, so
/// in their order: sinks take each publication for the socket's current
/// readiness. Here a run stalls in its first publication while another
/// thread's run changes a socket the first also changed: the second waits for
/// the first's publications.
#[test]
fn readiness_is_published_in_the_order_of_the_runs() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    // A quarter of the connection unread: one byte short of not writable.
    let chunk = vec![1; 32 * 1024];
    for len in [chunk.len(), super::socket_pair::CAPACITY / 4 - chunk.len()] {
        assert_eq!(
            core_socket::send(&pair.server, pair.accepted, &&chunk[..len], SendFlags::NONE),
            Ok(SocketOutcome::Completed(len))
        );
    }
    assert_eq!(test.published(pair.accepted), Some(ReadinessFlags::WRITE));
    let (held, release) = test.sink.hold(pair.connector);
    let (start, started) = mpsc::channel();
    thread::scope(|scope| {
        // The client's end of the stream: the connector's readiness changes,
        // whose publication is held, then the accepted end's.
        scope.spawn(|| core_socket::shutdown(&pair.client, pair.connector, ShutdownMode::Write));
        held.recv_timeout(TIMEOUT).unwrap();
        // The byte that leaves the accepted end not writable.
        scope.spawn(|| {
            start.send(()).unwrap();
            core_socket::send(&pair.server, pair.accepted, b"x", SendFlags::NONE)
        });
        started.recv_timeout(TIMEOUT).unwrap();
        // Long enough for the second run's publication to come first, if it
        // could.
        thread::sleep(Duration::from_millis(100));
        release.send(()).unwrap();
    });
    let current = ReadinessFlags::READ | ReadinessFlags::HANGUP;
    assert_eq!(pair.server.check_readiness(pair.accepted), Ok(current));
    assert_eq!(test.published(pair.accepted), Some(current));
}

#[test]
fn closing_with_unread_data_after_a_read_shutdown_resets_the_peer() {
    let test = Test::new(None);
    // Unread: held at the shutdown, or discarded after it, where Linux would
    // queue it.
    for after_shutdown in [false, true] {
        let pair = pair(&test, [127, 0, 0, 1]);
        let send = || core_socket::send(&pair.server, pair.accepted, b"unread", SendFlags::NONE);
        if !after_shutdown {
            assert_eq!(send(), Ok(SocketOutcome::Completed(6)));
        }
        assert_eq!(
            core_socket::shutdown(&pair.client, pair.connector, ShutdownMode::Read),
            Ok(SocketOutcome::Completed(()))
        );
        if after_shutdown {
            assert_eq!(send(), Ok(SocketOutcome::Completed(6)));
        }
        pair.client.close_object_reference(pair.connector).unwrap();
        // As on Linux: a reset, not an orderly end.
        assert_eq!(
            receive(&pair.server, pair.accepted, 8),
            Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
        );
        pair.server.close_object_reference(pair.accepted).unwrap();
        pair.server.close_object_reference(pair.listener).unwrap();
    }
}

#[test]
fn the_networks_broadcast_address_is_refused() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let process = test.process();
    let broadcast = address([10, 0, 2, 255], 9);
    let udp = test.socket(&process, SocketType::Datagram);
    assert_eq!(
        core_socket::send_to(&process, udp, b"x", SendFlags::NONE, Some(broadcast)),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    assert_eq!(
        core_socket::connect(&process, udp, broadcast),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
    let tcp = test.socket(&process, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&process, tcp, broadcast),
        Ok(SocketOutcome::Failed(SocketError::NetworkUnreachable))
    );
    assert!(wire.to_host.lock().is_empty());
}

#[test]
fn unread_data_outlives_time_wait() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    // The guest closes first, so it ends in TIME-WAIT.
    assert_eq!(
        core_socket::shutdown(&process, socket, ShutdownMode::Write),
        Ok(SocketOutcome::Completed(()))
    );
    host.close_echo(b"late");
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    // Well past TIME-WAIT, as on Linux, the data is still there to read.
    run_for(
        &test,
        &mut host,
        Duration::from_mins(2),
        Duration::from_secs(1),
    );
    assert_eq!(receive(&process, socket, 8), received(b"late"));
    assert_eq!(receive(&process, socket, 8), END);
}

#[test]
fn closing_a_listener_resets_all_its_unaccepted_connections() {
    let test = Test::new(None);
    let count = MAX_CLOSING + 36;
    let (server, listener) = listener(&test, address([127, 0, 0, 1], 8080), 1024);
    let mut connectors = Vec::new();
    // Clients in several processes, within their socket limits.
    for _ in 0..count.div_ceil(50) {
        let client = test.process();
        for _ in 0..50.min(count - connectors.len()) {
            let socket = test.socket(&client, SocketType::Stream);
            assert_eq!(
                core_socket::connect(&client, socket, address([127, 0, 0, 1], 8080)),
                Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
            );
            connectors.push((client.clone(), socket));
        }
    }
    server.close_object_reference(listener).unwrap();
    test.provider.poll();
    // As Linux's `inet_csk_listen_stop`.
    for (client, socket) in connectors {
        assert_eq!(
            receive(&client, socket, 8),
            Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
        );
    }
}

#[test]
fn data_after_both_shutdowns_resets_the_connection() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    assert_eq!(
        core_socket::shutdown(&process, socket, ShutdownMode::Both),
        Ok(SocketOutcome::Completed(()))
    );
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    host.sockets
        .get_mut::<tcp::Socket>(host.echo)
        .send_slice(b"more")
        .unwrap();
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    // As Linux (`tcp_rcv_state_process`): both ends see a reset.
    assert_eq!(
        receive(&process, socket, 8),
        Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
    );
    assert_eq!(
        host.sockets.get::<tcp::Socket>(host.echo).state(),
        tcp::State::Closed
    );
}

#[test]
fn a_guest_connection_discards_data_after_both_shutdowns() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    assert_eq!(
        core_socket::shutdown(&pair.client, pair.connector, ShutdownMode::Both),
        Ok(SocketOutcome::Completed(()))
    );
    assert_eq!(receive(&pair.server, pair.accepted, 8), END);
    // As on the userland broker: discarded, without a reset.
    for _ in 0..2 {
        assert_eq!(
            core_socket::send(&pair.server, pair.accepted, b"more", SendFlags::NONE),
            Ok(SocketOutcome::Completed(4))
        );
    }
    assert_eq!(receive(&pair.client, pair.connector, 8), END);
}

#[test]
fn an_unacknowledged_fin_times_out() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    wire.cut.store(true, Ordering::Relaxed);
    assert_eq!(
        core_socket::shutdown(&process, socket, ShutdownMode::Write),
        Ok(SocketOutcome::Completed(()))
    );
    run_for(
        &test,
        &mut host,
        Duration::from_mins(16),
        Duration::from_secs(5),
    );
    assert_eq!(
        receive(&process, socket, 8),
        Ok(SocketOutcome::Failed(SocketError::TimedOut))
    );
}

#[test]
fn a_keep_alive_timeout_is_a_timeout() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    core_socket::set_option(
        &process,
        socket,
        litebox_broker_protocol::socket::SocketOptionValue::KeepAlive(true),
    )
    .unwrap();
    wire.cut.store(true, Ordering::Relaxed);
    run_for(
        &test,
        &mut host,
        Duration::from_mins(16),
        Duration::from_secs(5),
    );
    assert_eq!(
        receive(&process, socket, 8),
        Ok(SocketOutcome::Failed(SocketError::TimedOut))
    );
}

#[test]
fn an_icmp_error_reaches_only_the_socket_that_sent_the_datagram() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 5000);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let closed = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 9);
    assert_eq!(
        core_socket::connect(&process, socket, closed),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    let deliver = |source: SocketAddrV4| {
        let packet = unreachable(3, source, closed);
        let mut frame = vec![0; 14];
        frame[..6].copy_from_slice(&wire.mac());
        frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x01]);
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        frame.extend(packet);
        wire.to_guest.lock().push_back(frame);
        test.provider.poll();
    };
    // About a datagram from another address, with the same port and peer:
    // as Linux (`__udp4_lib_err`), not this socket's.
    deliver(address([10, 0, 2, 99], 5000));
    assert_eq!(
        receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE).map(|_| ()),
        Err(BrokerError::WouldBlock)
    );
    deliver(SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000));
    assert_eq!(
        receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
}

#[test]
fn data_for_a_closed_socket_resets_the_sender() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    process.close_object_reference(socket).unwrap();
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    host.sockets
        .get_mut::<tcp::Socket>(host.echo)
        .send_slice(b"x")
        .unwrap();
    run_for(
        &test,
        &mut host,
        Duration::from_millis(100),
        Duration::from_millis(10),
    );
    // As Linux, at once: not after the closed socket's minute.
    assert_eq!(
        host.sockets.get::<tcp::Socket>(host.echo).state(),
        tcp::State::Closed
    );
}

#[test]
fn a_closing_connection_cannot_be_made_again() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let process = test.process();
    let source = address([0, 0, 0, 0], 5000);
    let echo = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, ECHO_PORT);
    let connect = |host: &mut Host| {
        let socket = test.socket(&process, SocketType::Stream);
        assert_eq!(
            core_socket::bind(&process, socket, source),
            Ok(SocketOutcome::Completed(source))
        );
        let status = core_socket::connect(&process, socket, echo);
        if status == Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting)) {
            pump(&test, host, |_| {
                test.published(socket)
                    .is_some_and(|flags| flags.contains(ReadinessFlags::WRITE))
            });
        }
        (socket, status)
    };
    let (socket, _) = connect(&mut host);
    // The host does not close: the connection waits in FIN-WAIT-2.
    process.close_object_reference(socket).unwrap();
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    // As Linux (with `SO_REUSEADDR`): the port binds again, but the same
    // connection is not made twice.
    let (_, status) = connect(&mut host);
    assert_eq!(
        status,
        Ok(SocketOutcome::Failed(SocketError::AddressNotAvailable))
    );
}

#[test]
fn a_pending_udp_error_fails_the_next_send() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let closed = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 9);
    assert_eq!(
        core_socket::connect(&process, socket, closed),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    let send = || core_socket::send_to(&process, socket, b"x", SendFlags::NONE, None);
    // Longer than an ICMP error quotes.
    assert_eq!(
        core_socket::send_to(&process, socket, &vec![0; 1000], SendFlags::NONE, None),
        Ok(SocketOutcome::Completed(1000))
    );
    pump(&test, &mut host, |_| {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::ERROR))
    });
    // As Linux: the port unreachable fails the next send, once.
    assert_eq!(
        send(),
        Ok(SocketOutcome::Failed(SocketError::ConnectionRefused))
    );
    assert_eq!(send(), Ok(SocketOutcome::Completed(1)));
}

#[test]
fn a_guest_connection_carries_what_was_sent_before_it_was_accepted() {
    let test = Test::new(None);
    let (server, listener) = listener(&test, address([127, 0, 0, 1], 8080), 4);
    let client = test.process();
    let socket = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, socket, address([127, 0, 0, 1], 8080)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(
        core_socket::send(&client, socket, b"early", SendFlags::NONE),
        Ok(SocketOutcome::Completed(5))
    );
    // Closed before being accepted, gracefully: still queued.
    client.close_object_reference(socket).unwrap();
    let SocketOutcome::Completed(accepted) =
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
    else {
        panic!("accept failed");
    };
    assert_eq!(receive(&server, accepted.handle, 8), received(b"early"));
    assert_eq!(receive(&server, accepted.handle, 8), END);
}

#[test]
fn aborting_an_unaccepted_guest_connection_withdraws_it() {
    let test = Test::new(None);
    let (server, listener) = listener(&test, address([127, 0, 0, 1], 8080), 4);
    let client = test.process();
    let socket = test.socket(&client, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&client, socket, address([127, 0, 0, 1], 8080)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    assert_eq!(test.published(listener), Some(ReadinessFlags::READ));
    assert_eq!(
        core_socket::shutdown(&client, socket, ShutdownMode::Abort),
        Ok(SocketOutcome::Completed(()))
    );
    client.close_object_reference(socket).unwrap();
    // As on the userland broker.
    assert_eq!(test.published(listener), Some(ReadinessFlags::default()));
    assert_eq!(
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).map(|_| ()),
        Err(BrokerError::WouldBlock)
    );
    assert!(test.provider.0.stack.lock().sockets.pairs.is_empty());
}

#[test]
fn one_process_cannot_fill_a_guest_sockets_queue() {
    let test = Test::new(None);
    let receiver_process = test.process();
    let receiver = test.socket(&receiver_process, SocketType::Datagram);
    let bound = address([127, 0, 0, 1], 5000);
    assert_eq!(
        core_socket::bind(&receiver_process, receiver, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let send = |process: &BrokerProcess, socket| {
        core_socket::send_to(process, socket, b"x", SendFlags::NONE, Some(bound))
    };
    let flooder = test.process();
    let flood = test.socket(&flooder, SocketType::Datagram);
    for _ in 0..40 {
        assert_eq!(send(&flooder, flood), Ok(SocketOutcome::Completed(1)));
    }
    let other = test.process();
    let socket = test.socket(&other, SocketType::Datagram);
    assert_eq!(send(&other, socket), Ok(SocketOutcome::Completed(1)));
    // As on the userland broker: 16 from the flooder, then the other's.
    let mut count = 0;
    while let Ok(SocketOutcome::Completed(_)) =
        receive_data_from(&receiver_process, receiver, 8, ReceiveFromFlags::NONE)
    {
        count += 1;
    }
    assert_eq!(count, 17);
}

#[test]
fn a_guest_datagram_outlives_its_sending_process() {
    let test = Test::new(None);
    let receiver_process = test.process();
    let receiver = test.socket(&receiver_process, SocketType::Datagram);
    let bound = address([127, 0, 0, 1], 5000);
    assert_eq!(
        core_socket::bind(&receiver_process, receiver, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let sender = test.process();
    let socket = test.socket(&sender, SocketType::Datagram);
    assert_eq!(
        core_socket::send_to(&sender, socket, b"x", SendFlags::NONE, Some(bound)),
        Ok(SocketOutcome::Completed(1))
    );
    let senders = || -> Vec<Option<ProcessKey>> {
        let stack = test.provider.0.stack.lock();
        stack
            .entries
            .values()
            .flat_map(|entry| match &entry.kind {
                Kind::Udp(udp) => udp.senders().collect(),
                Kind::Tcp(_) => Vec::new(),
            })
            .collect()
    };
    assert_eq!(senders(), [Some(sender.key())]);
    // Charged to no process, as the sender's accounts are gone.
    sender.cleanup(true);
    assert_eq!(senders(), [None]);
    let SocketOutcome::Completed(datagram) =
        receive_data_from(&receiver_process, receiver, 8, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert_eq!(datagram.data, b"x");
}

#[test]
fn guest_connections_count_the_memory_they_hold() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    let queued = || test.provider.0.stack.lock().sockets.queued;
    let chunk = vec![1; 32 * 1024];
    while let Ok(SocketOutcome::Completed(_)) =
        core_socket::send(&pair.client, pair.connector, &chunk, SendFlags::NONE)
    {}
    let full = queued();
    assert!(full >= super::socket_pair::CAPACITY);
    let drain = |len: usize| {
        let mut left = len;
        while left > 0 {
            let SocketOutcome::Completed(StreamData::Received(data)) =
                receive(&pair.server, pair.accepted, left.min(32 * 1024)).unwrap()
            else {
                panic!("receive failed");
            };
            left -= data.len();
        }
    };
    // Mostly read: the queue keeps its memory, which still counts, and
    // takes writes even with the stack's budget used up.
    drain(super::socket_pair::CAPACITY * 3 / 4);
    assert_eq!(queued(), full);
    let room = {
        let mut stack = test.provider.0.stack.lock();
        let room = stack.sockets.room();
        stack.sockets.queued += room;
        room
    };
    test.provider.poll();
    assert!(
        test.published(pair.connector)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
    test.provider.0.stack.lock().sockets.queued -= room;
    // All read: freed.
    drain(super::socket_pair::CAPACITY - super::socket_pair::CAPACITY * 3 / 4);
    assert_eq!(queued(), 0);
    // Held apart by a read shutdown, it counts until read.
    assert_eq!(
        core_socket::send(&pair.client, pair.connector, b"held", SendFlags::NONE),
        Ok(SocketOutcome::Completed(4))
    );
    assert_eq!(
        core_socket::shutdown(&pair.server, pair.accepted, ShutdownMode::Read),
        Ok(SocketOutcome::Completed(()))
    );
    assert!(queued() >= 4);
    assert_eq!(receive(&pair.server, pair.accepted, 8), received(b"held"));
    assert_eq!(queued(), 0);
}

#[test]
fn a_udp_read_shutdown_drops_datagrams_from_outside() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 5000);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    // Datagrams from a destination the socket sent to.
    let sender = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 6000);
    assert_eq!(
        core_socket::send_to(&process, socket, b"query", SendFlags::NONE, Some(sender)),
        Ok(SocketOutcome::Completed(5))
    );
    let deliver = |payload: &[u8]| {
        wire.to_guest.lock().push_back(udp_frame(
            wire,
            sender,
            SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000),
            payload,
        ));
        test.provider.poll();
    };
    deliver(b"queued");
    // An unconnected socket records shutdown even though the call fails.
    // Only read shutdown discards what is queued and releases its charge.
    for (mode, queued) in [
        (ShutdownMode::Write, b"queued".len()),
        (ShutdownMode::Read, 0),
        (ShutdownMode::Both, 0),
    ] {
        assert_eq!(
            core_socket::shutdown(&process, socket, mode),
            Ok(SocketOutcome::Failed(SocketError::NotConnected))
        );
        assert_eq!(test.provider.0.stack.lock().sockets.queued, queued);
    }
    deliver(b"late");
    assert!(wire.to_guest.lock().is_empty());
    assert_eq!(test.provider.0.stack.lock().sockets.queued, 0);
}

#[test]
fn datagrams_to_a_neighbor_that_never_answers_are_dropped() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let mut udp = smoltcp::socket::udp::Socket::new(
        smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
            vec![0; 4096],
        ),
        smoltcp::socket::udp::PacketBuffer::new(
            vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 4],
            vec![0; 4096],
        ),
    );
    udp.bind(53).unwrap();
    let host_udp = host.sockets.add(udp);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let send =
        |data: &[u8], to| core_socket::send_to(&process, socket, &data, SendFlags::NONE, Some(to));
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    // Nothing answers ARP for it.
    let unanswered = address([10, 0, 2, 77], 9);
    // Empty ones take a packet slot each, but no payload.
    while send(b"", unanswered) == Ok(SocketOutcome::Completed(0)) {}
    assert!(
        !test
            .published(socket)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
    run_for(
        &test,
        &mut host,
        Duration::from_secs(4),
        Duration::from_millis(100),
    );
    assert!(
        test.published(socket)
            .unwrap()
            .contains(ReadinessFlags::WRITE)
    );
    // Nor does the stack still wait for the neighbor, polled at once.
    assert!(
        test.provider
            .next_deadline()
            .is_none_or(|next| next > test.clock.now() + MIN_POLL_DELAY)
    );
    assert_eq!(send(b"lost", unanswered), Ok(SocketOutcome::Completed(4)));
    run_for(
        &test,
        &mut host,
        Duration::from_secs(1),
        Duration::from_millis(100),
    );
    assert_eq!(send(b"behind", gateway), Ok(SocketOutcome::Completed(6)));
    // Dropped, as on Linux after the neighbor's solicitations, and the
    // socket sends again. (On Linux, what is to other neighbors never waits
    // behind it; smoltcp's single queue cannot tell them apart.)
    run_for(
        &test,
        &mut host,
        Duration::from_secs(4),
        Duration::from_millis(100),
    );
    assert_eq!(send(b"later", gateway), Ok(SocketOutcome::Completed(5)));
    let mut got = Vec::new();
    pump(&test, &mut host, |host| {
        let udp = host
            .sockets
            .get_mut::<smoltcp::socket::udp::Socket>(host_udp);
        while let Ok((data, _)) = udp.recv() {
            got.push(data.to_vec());
        }
        !got.is_empty()
    });
    assert_eq!(got, [b"later".to_vec()]);
}

/// As on Linux, a closed UDP socket's datagrams still go out once their neighbor answers, or are
/// dropped as an open one's would be.
#[test]
fn a_closed_udp_socket_s_datagrams_still_go_out() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_udp = host_udp(&mut host, 53);
    let process = test.process();
    let send_and_close = |destination| {
        let socket = test.socket(&process, SocketType::Datagram);
        assert_eq!(
            core_socket::send_to(
                &process,
                socket,
                b"sent",
                SendFlags::NONE,
                Some(destination)
            ),
            Ok(SocketOutcome::Completed(4))
        );
        process.close_object_reference(socket).unwrap();
    };
    // Before the host answers ARP.
    send_and_close(SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53));
    pump(&test, &mut host, |host| {
        !host_received(host, host_udp).is_empty()
    });
    send_and_close(address([10, 0, 2, 77], 9));
    run_for(
        &test,
        &mut host,
        udp::UNSENT_TIMEOUT,
        Duration::from_millis(100),
    );
    assert_eq!(test.provider.0.stack.lock().sockets.unsent.len(), 0);
}

/// As on Linux, a closed UDP socket's port is free at once, though its datagrams wait to go out,
/// and its memory too.
#[test]
fn a_closed_udp_socket_s_port_is_free_at_once() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let process = test.process();
    let bound = address([0, 0, 0, 0], 5000);
    let bind = || {
        let socket = test.socket(&process, SocketType::Datagram);
        assert_eq!(
            core_socket::bind(&process, socket, bound),
            Ok(SocketOutcome::Completed(bound))
        );
        socket
    };
    let closed = bind();
    // Nothing answers ARP for it.
    let unanswered = address([10, 0, 2, 77], 9);
    assert_eq!(
        core_socket::send_to(&process, closed, b"lost", SendFlags::NONE, Some(unanswered)),
        Ok(SocketOutcome::Completed(4))
    );
    process.close_object_reference(closed).unwrap();
    let room = {
        let mut stack = test.provider.0.stack.lock();
        let room = stack.sockets.room();
        stack.sockets.queued += room;
        room
    };
    let socket = bind();
    test.provider.0.stack.lock().sockets.queued -= room;
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    // It takes datagrams from where it sent.
    assert_eq!(
        core_socket::send_to(&process, socket, b"query", SendFlags::NONE, Some(gateway)),
        Ok(SocketOutcome::Completed(5))
    );
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000);
    wire.to_guest
        .lock()
        .push_back(udp_frame(wire, gateway, guest, b"for the new one"));
    test.provider.poll();
    let SocketOutcome::Completed(datagram) =
        receive_data_from(&process, socket, 64, ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert_eq!(datagram.data, b"for the new one");
}

#[test]
fn udp_timeout_precedes_the_next_arp_retry() {
    udp_timeout_precedes_the_next_arp_retry_if(false);
}

/// As if it were open.
#[test]
fn udp_timeout_precedes_the_next_arp_retry_after_a_close() {
    udp_timeout_precedes_the_next_arp_retry_if(true);
}

fn udp_timeout_precedes_the_next_arp_retry_if(close: bool) {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let unanswered = address([10, 0, 2, 77], 9);
    let send = |data: &[u8]| {
        core_socket::send_to(&process, socket, &data, SendFlags::NONE, Some(unanswered))
    };
    // Start ARP half a second before the payload starts the timeout.
    assert_eq!(send(b""), Ok(SocketOutcome::Completed(0)));
    run_for(
        &test,
        &mut host,
        Duration::from_millis(500),
        Duration::from_millis(100),
    );
    assert_eq!(send(b"lost"), Ok(SocketOutcome::Completed(4)));
    let queued = test.clock.now();
    if close {
        process.close_object_reference(socket).unwrap();
    }
    // The next ARP retry is now later than the timeout.
    run_for(
        &test,
        &mut host,
        Duration::from_millis(2600),
        Duration::from_millis(100),
    );
    let deadline = test.provider.next_deadline().unwrap();
    assert!(
        deadline <= queued + super::udp::UNSENT_TIMEOUT,
        "{deadline:?}"
    );
}

#[test]
fn sending_an_empty_datagram_restarts_the_timeout() {
    sending_an_empty_datagram_restarts_the_timeout_if(false);
}

/// As if it were open.
#[test]
fn sending_an_empty_datagram_restarts_the_timeout_after_a_close() {
    sending_an_empty_datagram_restarts_the_timeout_if(true);
}

fn sending_an_empty_datagram_restarts_the_timeout_if(close: bool) {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let port = udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    // Only the second destination still needs ARP.
    let neighbor = address([10, 0, 2, 2], 53);
    host.interface.update_ip_addrs(|addresses| {
        addresses
            .push(IpCidr::new((*neighbor.ip()).into(), 24))
            .unwrap();
    });
    *wire.budget.lock() = Some(0);
    send_to_host(&process, socket, 53, b"");
    assert_eq!(
        core_socket::send_to(&process, socket, b"B", SendFlags::NONE, Some(neighbor)),
        Ok(SocketOutcome::Completed(1))
    );
    if close {
        process.close_object_reference(socket).unwrap();
    }
    test.clock.advance(Duration::from_millis(2900));
    *wire.budget.lock() = None;
    test.provider.poll();
    // Poll at the original timeout, then let the neighbor answer at 3.1 s.
    test.clock.advance(Duration::from_millis(100));
    test.provider.poll();
    test.clock.advance(Duration::from_millis(100));
    host.poll(&test.clock);
    test.provider.poll();
    host.poll(&test.clock);
    assert_eq!(
        host_received(&mut host, host_socket),
        [(port, vec![]), (port, vec![b'B'])]
    );
}

#[test]
fn queue_padding_does_not_hide_udp_progress() {
    const FRAME: usize = ETHERNET_MTU - ETHERNET_HEADER_LEN - IPV4_HEADER_LEN - UDP_HEADER_LEN;
    // The rest of the queue's slots, filling it to just short of its end.
    const LONG: usize = (udp::EXTERNAL_PAYLOAD - FRAME) / (udp::PACKETS - 2);
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let host_socket = host_udp(&mut host, 53);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    udp_socket_known_to_host(&test, &mut host, host_socket, &process, socket);
    let gateway = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    let send = |data: &[u8], destination| {
        core_socket::send_to(&process, socket, &data, SendFlags::NONE, Some(destination))
    };
    *wire.budget.lock() = Some(0);
    send_to_host(&process, socket, 53, &[0; FRAME]);
    send_to_host(&process, socket, 53, &[1]);
    let unanswered = address([10, 0, 2, 77], 53);
    for _ in 2..udp::PACKETS {
        assert_eq!(
            send(&[0; LONG], unanswered),
            Ok(SocketOutcome::Completed(LONG))
        );
    }
    *wire.budget.lock() = Some(1);
    test.provider.poll();
    test.clock.advance(Duration::from_millis(2900));
    *wire.budget.lock() = None;
    // Padding at wraparound outweighs the one byte sent in this run.
    assert_eq!(send(&[0; FRAME], gateway), Err(BrokerError::WouldBlock));
    assert_eq!(
        test.provider.0.stack.lock().udp_deadline,
        Some(test.clock.now() + udp::UNSENT_TIMEOUT)
    );
}

#[test]
fn a_reset_after_both_sides_closed_is_reported_while_data_was_unacknowledged() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    host.close_echo(b"");
    pump(&test, &mut host, |_| receive(&process, socket, 8) == END);
    // The guest's last data and FIN are lost, and the host resets.
    wire.cut.store(true, Ordering::Relaxed);
    assert_eq!(
        core_socket::send(&process, socket, b"unread", SendFlags::NONE),
        Ok(SocketOutcome::Completed(6))
    );
    assert_eq!(
        core_socket::shutdown(&process, socket, ShutdownMode::Write),
        Ok(SocketOutcome::Completed(()))
    );
    wire.cut.store(false, Ordering::Relaxed);
    host.sockets.get_mut::<tcp::Socket>(host.echo).abort();
    pump(&test, &mut host, |_| {
        test.published(socket)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    });
    assert_eq!(
        receive(&process, socket, 8),
        Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
    );
}

/// Checks that `socket`, whose peer reset it, is closed both ways, as on
/// Linux.
fn assert_closed_by_reset(test: &Test, process: &BrokerProcess, socket: ObjectHandle) {
    let closed = ReadinessFlags::READ
        | ReadinessFlags::WRITE
        | ReadinessFlags::HANGUP
        | ReadinessFlags::CLOSED;
    assert_eq!(test.published(socket), Some(closed | ReadinessFlags::ERROR));
    for error in [SocketError::ConnectionReset, SocketError::Shutdown] {
        assert_eq!(
            core_socket::send(process, socket, b"x", SendFlags::NONE),
            Ok(SocketOutcome::Failed(error))
        );
    }
    assert_eq!(
        core_socket::shutdown(process, socket, ShutdownMode::Write),
        Ok(SocketOutcome::Failed(SocketError::NotConnected))
    );
    assert_eq!(receive(process, socket, 8), END);
    assert_eq!(test.published(socket), Some(closed));
}

#[test]
fn an_external_connection_reset_is_closed_both_ways() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    host.sockets.get_mut::<tcp::Socket>(host.echo).abort();
    pump(&test, &mut host, |_| {
        test.published(socket)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    });
    assert_closed_by_reset(&test, &process, socket);
}

#[test]
fn a_guest_connection_reset_is_closed_both_ways() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    assert_eq!(
        core_socket::shutdown(&pair.server, pair.accepted, ShutdownMode::Abort),
        Ok(SocketOutcome::Completed(()))
    );
    pair.server.close_object_reference(pair.accepted).unwrap();
    assert_closed_by_reset(&test, &pair.client, pair.connector);
}

#[test]
fn a_closed_connection_keeps_time_wait() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let (process, socket) = echo_connection(&test, &mut host);
    // The guest closes first, so it ends in TIME-WAIT.
    process.close_object_reference(socket).unwrap();
    host.close_echo(b"");
    run_for(
        &test,
        &mut host,
        Duration::from_secs(5),
        Duration::from_millis(100),
    );
    // Kept for smoltcp's TIME-WAIT (Linux's is longer), so the peer's
    // retransmitted FIN would be acknowledged, not reset.
    assert_eq!(test.provider.0.stack.lock().closing.len(), 1);
    run_for(
        &test,
        &mut host,
        Duration::from_secs(10),
        Duration::from_millis(100),
    );
    assert!(test.provider.0.stack.lock().closing.is_empty());
}

#[test]
fn a_shutdown_while_connecting_ends_the_attempt() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Stream);
    assert_eq!(
        core_socket::connect(&process, socket, address([10, 0, 2, 77], 80)),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connecting))
    );
    assert_eq!(
        core_socket::shutdown(&process, socket, ShutdownMode::Write),
        Ok(SocketOutcome::Completed(()))
    );
    test.provider.poll();
    assert!(
        test.published(socket)
            .unwrap()
            .contains(ReadinessFlags::ERROR)
    );
    // As on Linux, the attempt is gone (no reset is sent), and it reports
    // the reset once.
    assert_eq!(test.provider.0.stack.lock().sockets.set.iter().count(), 1);
    assert_eq!(
        core_socket::status(&process, socket).unwrap().status,
        SocketConnectionStatus::Failed(SocketError::ConnectionReset)
    );
    assert_eq!(
        core_socket::take_error(&process, socket),
        Ok(Some(SocketError::ConnectionReset))
    );
    assert_eq!(core_socket::take_error(&process, socket), Ok(None));
}

#[test]
fn a_waiting_peek_is_woken_despite_a_receive_meanwhile() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    let send =
        |data: &[u8]| core_socket::send(&pair.client, pair.connector, &data, SendFlags::NONE);
    assert_eq!(send(b"abcd"), Ok(SocketOutcome::Completed(4)));
    assert_eq!(
        receive_data(
            &pair.server,
            pair.accepted,
            8,
            ReceiveFlags(ReceiveFlags::PEEK.0 | ReceiveFlags::WAITALL.0),
            0,
            8
        ),
        Err(BrokerError::WouldBlock)
    );
    assert_eq!(receive(&pair.server, pair.accepted, 2), received(b"ab"));
    let publications = || test.sink.0.lock().len();
    let before = publications();
    // Readable all along: only the peek's wakeup is published.
    assert_eq!(send(b"efghij"), Ok(SocketOutcome::Completed(6)));
    assert!(publications() > before);
}

#[test]
fn a_peek_continues_only_for_its_reader() {
    let test = Test::new(None);
    let pair = pair(&test, [127, 0, 0, 1]);
    let chunk = litebox_broker_protocol::socket::MAX_SOCKET_TRANSFER_SIZE;
    let (first, second) = (vec![0x41; chunk as usize], vec![0x42; chunk as usize]);
    for data in [&first, &second] {
        assert_eq!(
            core_socket::send(&pair.client, pair.connector, &data, SendFlags::NONE),
            Ok(SocketOutcome::Completed(data.len()))
        );
    }
    let sharer = test.process();
    let duplicate = pair
        .server
        .duplicate_object_reference_to(pair.accepted, &sharer, ObjectRights::all())
        .unwrap();
    let peek = |process: &BrokerProcess, handle, offset| {
        receive_data(
            process,
            handle,
            chunk as usize,
            ReceiveFlags::PEEK,
            offset,
            2 * chunk,
        )
    };
    assert_eq!(peek(&pair.server, pair.accepted, 0), received(&first));
    assert_eq!(
        peek(&sharer, duplicate, chunk),
        Err(BrokerError::WouldBlock)
    );
    assert_eq!(peek(&pair.server, pair.accepted, chunk), received(&second));

    // A receive by another reader interrupts the peek, even one that
    // consumes nothing.
    assert_eq!(peek(&pair.server, pair.accepted, 0), received(&first));
    assert_eq!(peek(&sharer, duplicate, 0), received(&first));
    assert_eq!(
        peek(&pair.server, pair.accepted, chunk),
        Err(BrokerError::WouldBlock)
    );
    assert_eq!(peek(&sharer, duplicate, chunk), received(&second));
    assert_eq!(
        receive(&sharer, duplicate, chunk as usize),
        received(&first)
    );
    assert_eq!(
        peek(&sharer, duplicate, chunk),
        Err(BrokerError::WouldBlock)
    );
}

#[test]
fn an_unconnected_udp_socket_takes_datagrams_only_from_those_it_sent_to() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 5000);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000);
    let server = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    let receive = || receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE);
    let arrive = |source, data: &[u8]| {
        wire.to_guest
            .lock()
            .push_back(udp_frame(wire, source, guest, data));
        test.provider.poll();
    };
    arrive(server, b"unsolicited");
    assert_eq!(receive().map(|_| ()), Err(BrokerError::WouldBlock));
    assert_eq!(
        core_socket::send_to(&process, socket, b"query", SendFlags::NONE, Some(server)),
        Ok(SocketOutcome::Completed(5))
    );
    // Another port of the same host is another sender.
    arrive(
        SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 54),
        b"stranger",
    );
    arrive(server, b"answer");
    let SocketOutcome::Completed(datagram) = receive().unwrap() else {
        panic!("receive failed");
    };
    assert_eq!(
        (datagram.data, datagram.source_address),
        (b"answer".to_vec(), server)
    );
    assert_eq!(receive().map(|_| ()), Err(BrokerError::WouldBlock));
}

#[test]
fn a_udp_socket_takes_datagrams_from_its_most_recent_destinations() {
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::new(Some(wire));
    let mut host = Host::new(wire, &test.clock);
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 7000);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 7000);
    let destination = |port| SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, port);
    let mut send = |port| {
        let sent = core_socket::send_to(
            &process,
            socket,
            b"x",
            SendFlags::NONE,
            Some(destination(port)),
        );
        pump(&test, &mut host, |_| true);
        sent
    };
    for port in (1000..).take(udp::MAX_UDP_CONTACTED) {
        assert_eq!(send(port), Ok(SocketOutcome::Completed(1)));
    }
    // Sending to the first again makes the second the one sent to least recently.
    assert_eq!(send(1000), Ok(SocketOutcome::Completed(1)));
    assert_eq!(send(5000), Ok(SocketOutcome::Completed(1)));

    let arrive = |port, data: &[u8]| {
        wire.to_guest
            .lock()
            .push_back(udp_frame(wire, destination(port), guest, data));
        test.provider.poll();
    };
    arrive(1001, b"evicted");
    arrive(1000, b"first");
    arrive(5000, b"newest");
    let receive = || receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE);
    for (port, data) in [(1000, &b"first"[..]), (5000, &b"newest"[..])] {
        let SocketOutcome::Completed(datagram) = receive().unwrap() else {
            panic!("receive failed");
        };
        assert_eq!(
            (datagram.data, datagram.source_address),
            (data.to_vec(), destination(port))
        );
    }
    assert_eq!(receive().map(|_| ()), Err(BrokerError::WouldBlock));
}

/// A link with a larger MTU carries packets up to it whole, both ways; one byte more is
/// fragmented.
#[test]
fn a_larger_mtu_carries_packets_up_to_it_whole() {
    let wire: &'static Wire = Box::leak(Box::new(Wire {
        large: true,
        ..Wire::default()
    }));
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 5000);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let server = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 53);
    let largest = LARGE_MTU - IPV4_HEADER_LEN - UDP_HEADER_LEN;
    // The guest's ARP request goes first.
    wire.to_guest.lock().push_back(arp_request(wire));
    test.provider.poll();
    wire.to_host.lock().clear();
    for (len, frames) in [(largest, 1), (largest + 1, 2)] {
        let data = vec![7; len];
        assert_eq!(
            core_socket::send_to(&process, socket, &data, SendFlags::NONE, Some(server)),
            Ok(SocketOutcome::Completed(len))
        );
        test.provider.poll();
        let sent: Vec<usize> = wire
            .to_host
            .lock()
            .drain(..)
            .map(|frame| frame.len())
            .collect();
        assert_eq!(sent.len(), frames, "{len}: {sent:?}");
        assert!(
            sent.iter()
                .all(|&frame| frame <= ETHERNET_HEADER_LEN + LARGE_MTU)
        );
    }
    let data = vec![7; largest];
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000);
    wire.to_guest
        .lock()
        .push_back(udp_frame(wire, server, guest, &data));
    test.provider.poll();
    let SocketOutcome::Completed(datagram) =
        receive_data_from(&process, socket, data.len(), ReceiveFromFlags::NONE).unwrap()
    else {
        panic!("receive failed");
    };
    assert_eq!(datagram.data, data);
}

#[test]
fn a_route_mtu_limits_sends_but_not_replies_on_the_link() {
    use smoltcp::wire::{EthernetFrame, EthernetProtocol};
    let wire: &'static Wire = Box::leak(Box::default());
    let route_mtu = 1450;
    let ipv4 = Ipv4Config::default()
        .with_route_mtu(route_mtu)
        .unwrap()
        .with_gateway_mac(EthernetAddress([2, 0, 0, 0, 0, 1]))
        .unwrap();
    let test = Test::configured(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        ipv4,
        &anywhere(),
    );
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 5000);
    assert_eq!(
        core_socket::bind(&process, socket, guest),
        Ok(SocketOutcome::Completed(guest))
    );
    let remote = address([192, 0, 2, 42], 53);
    let data = vec![7; MTU - IPV4_HEADER_LEN - UDP_HEADER_LEN];
    // The permanent gateway doesn't answer ARP, even after smoltcp's cache expires.
    for _ in 0..2 {
        assert_eq!(
            core_socket::send_to(&process, socket, &data, SendFlags::NONE, Some(remote)),
            Ok(SocketOutcome::Completed(data.len()))
        );
        test.provider.poll();
        let sent = wire.to_host.lock().drain(..).collect::<Vec<_>>();
        assert_eq!(sent.len(), 2);
        for frame in sent {
            assert!(frame.len() <= ETHERNET_HEADER_LEN + route_mtu);
            let ethernet = EthernetFrame::new_checked(&frame[..]).unwrap();
            assert_eq!(ethernet.ethertype(), EthernetProtocol::Ipv4);
            assert_eq!(ethernet.dst_addr(), EthernetAddress([2, 0, 0, 0, 0, 1]));
        }
        wire.to_guest
            .lock()
            .push_back(udp_frame(wire, remote, guest, &data));
        test.provider.poll();
        let SocketOutcome::Completed(datagram) =
            receive_data_from(&process, socket, data.len(), ReceiveFromFlags::NONE).unwrap()
        else {
            panic!("receive failed");
        };
        assert_eq!(datagram.data, data);
        test.clock.advance(Duration::from_secs(120));
    }
}

#[test]
fn a_permanent_gateway_is_ready_for_the_first_ingress_reply() {
    use smoltcp::wire::{IpProtocol as Protocol, TcpControl};
    let wire: &'static Wire = Box::leak(Box::default());
    let ipv4 = Ipv4Config::new(GUEST_IPV4_ADDRESS, 32, HOST_GATEWAY_IPV4_ADDRESS)
        .unwrap()
        .with_gateway_mac(EthernetAddress([2, 0, 0, 0, 0, 1]))
        .unwrap();
    let test = Test::configured(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        ipv4,
        &anywhere(),
    );
    wire.to_guest
        .lock()
        .extend(fragments_to_guest(Protocol::Icmp, 1, &echo_request(32)));
    test.provider.poll();
    assert_echo_reply(&packets_to_host(wire), 32);
    wire.to_host.lock().clear();

    // A closed port's reset is also generated during ingress, even after the cache expires.
    test.clock.advance(Duration::from_secs(120));
    wire.to_guest.lock().push_back(tcp_frame(
        wire,
        address([192, 0, 2, 1], 4000),
        80,
        TcpControl::Syn,
        1,
        None,
    ));
    test.provider.poll();
    assert!(matches!(tcp_to_host(wire).as_slice(), [(true, _)]));
}

#[test]
fn a_permanent_gateway_survives_neighbor_cache_pressure_during_ingress() {
    use smoltcp::wire::{ArpPacket, IpProtocol as Protocol, TcpControl};
    let wire: &'static Wire = Box::leak(Box::default());
    let ipv4 = Ipv4Config::default()
        .with_gateway_mac(EthernetAddress([2, 0, 0, 0, 0, 1]))
        .unwrap();
    let test = Test::configured(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        ipv4,
        &anywhere(),
    );
    // Fill smoltcp's eight entries before each immediate reply in the same poll.
    let burst = |first: u8| {
        wire.to_guest.lock().extend((first..first + 8).map(|last| {
            let mut frame = arp_request(wire);
            ArpPacket::new_unchecked(&mut frame[ETHERNET_HEADER_LEN..])
                .set_source_protocol_addr(&[10, 0, 2, last]);
            frame
        }));
    };
    burst(16);
    wire.to_guest
        .lock()
        .extend(fragments_to_guest(Protocol::Icmp, 1, &echo_request(32)));
    burst(24);
    wire.to_guest.lock().push_back(tcp_frame(
        wire,
        address([192, 0, 2, 1], 4000),
        80,
        TcpControl::Syn,
        1,
        None,
    ));
    test.provider.poll();
    let packets = packets_to_host(wire);
    assert_eq!(packets.len(), 2);
    assert_echo_reply(&packets[..1], 32);
    assert!(matches!(tcp_to_host(wire).as_slice(), [(true, _)]));
}

#[test]
fn a_permanent_gateway_does_not_wait_for_another_neighbors_arp() {
    use smoltcp::wire::{EthernetFrame, EthernetProtocol};
    let wire: &'static Wire = Box::leak(Box::default());
    let ipv4 = Ipv4Config::default()
        .with_gateway_mac(EthernetAddress([2, 0, 0, 0, 0, 1]))
        .unwrap();
    let test = Test::configured(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        ipv4,
        &anywhere(),
    );
    let process = test.process();
    for ip in [[10, 0, 2, 42], [192, 0, 2, 42]] {
        let socket = test.socket(&process, SocketType::Datagram);
        assert_eq!(
            core_socket::send_to(
                &process,
                socket,
                b"query",
                SendFlags::NONE,
                Some(address(ip, 53))
            ),
            Ok(SocketOutcome::Completed(5))
        );
    }
    test.provider.poll();
    let sent: Vec<_> = wire
        .to_host
        .lock()
        .iter()
        .map(|frame| EthernetFrame::new_checked(&frame[..]).unwrap().ethertype())
        .collect();
    assert_eq!(sent, [EthernetProtocol::Arp, EthernetProtocol::Ipv4]);
}

#[test]
fn a_connected_subnet_answers_arp_without_replacing_the_gateway() {
    check_off_link_arp(24);
}

#[test]
fn a_point_to_point_link_answers_arp_without_replacing_the_gateway() {
    check_off_link_arp(32);
}

fn check_off_link_arp(prefix: u8) {
    use smoltcp::wire::{ArpOperation, ArpPacket, EthernetFrame, EthernetProtocol};
    let wire: &'static Wire = Box::leak(Box::default());
    let test = Test::configured(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        Publishing::default(),
        Ipv4Config::new(GUEST_IPV4_ADDRESS, prefix, HOST_GATEWAY_IPV4_ADDRESS).unwrap(),
        &anywhere(),
    );
    let request = arp_request(wire);
    let gateway = EthernetFrame::new_checked(&request[..]).unwrap().src_addr();
    wire.to_guest.lock().push_back(request.clone());
    test.provider.poll();
    wire.to_host.lock().clear();

    let mac = EthernetAddress([2, 0, 0, 0, 0, 42]);
    for ip in [[0; 4], [192, 0, 2, 42]] {
        let mut other = request.clone();
        let mut frame = EthernetFrame::new_unchecked(&mut other[..]);
        frame.set_dst_addr(EthernetAddress::BROADCAST);
        frame.set_src_addr(mac);
        let mut arp = ArpPacket::new_unchecked(frame.payload_mut());
        arp.set_source_hardware_addr(&mac.0);
        arp.set_source_protocol_addr(&ip);
        wire.to_guest.lock().push_back(other);
        test.provider.poll();
        let reply = wire.to_host.lock().pop_front().unwrap();
        let reply = EthernetFrame::new_checked(&reply[..]).unwrap();
        assert_eq!(reply.dst_addr(), mac);
        let arp = ArpPacket::new_checked(reply.payload()).unwrap();
        assert_eq!(arp.operation(), ArpOperation::Reply);
        assert_eq!(arp.source_protocol_addr(), GUEST_IPV4_ADDRESS.octets());
        assert_eq!(arp.target_protocol_addr(), ip);
    }

    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let remote = address([192, 0, 2, 5], 53);
    assert_eq!(
        core_socket::send_to(&process, socket, b"query", SendFlags::NONE, Some(remote)),
        Ok(SocketOutcome::Completed(5))
    );
    let sent = wire.to_host.lock().pop_front().unwrap();
    let sent = EthernetFrame::new_checked(&sent[..]).unwrap();
    assert_eq!(sent.ethertype(), EthernetProtocol::Ipv4);
    assert_eq!(sent.dst_addr(), gateway);
}

/// The host's ARP request for the guest, which tells the guest the host's MAC.
fn arp_request(wire: &Wire) -> Vec<u8> {
    use smoltcp::wire::{ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol};
    let host = EthernetAddress([0x02, 0, 0, 0, 0, 0x01]);
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: host,
        source_protocol_addr: HOST_GATEWAY_IPV4_ADDRESS,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: GUEST_IPV4_ADDRESS,
    };
    let mut frame = vec![0; ETHERNET_HEADER_LEN + arp.buffer_len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut frame);
    ethernet.set_src_addr(host);
    ethernet.set_dst_addr(EthernetAddress(wire.mac()));
    ethernet.set_ethertype(EthernetProtocol::Arp);
    arp.emit(&mut ArpPacket::new_unchecked(ethernet.payload_mut()));
    frame
}

/// Without path MTU discovery, what leaves a link with a larger MTU whole may be fragmented by a
/// router onto a smaller one, as what leaves one of 1,500 bytes is fragmented by the device:
/// none goes with Don't Fragment, and each has an identification of its own.
#[test]
fn a_router_onto_a_smaller_link_may_fragment_what_leaves_whole() {
    use smoltcp::wire::{EthernetFrame, Ipv4Packet};
    let wire: &'static Wire = Box::leak(Box::new(Wire {
        large: true,
        ..Wire::default()
    }));
    let test = Test::new(Some(wire));
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    wire.to_guest.lock().push_back(arp_request(wire));
    test.provider.poll();
    wire.to_host.lock().clear();
    // Beyond the gateway, past a link of 1,500 bytes.
    let remote = address([192, 0, 2, 1], 53);
    for _ in 0..2 {
        assert_eq!(
            core_socket::send_to(&process, socket, &[7; 2000], SendFlags::NONE, Some(remote)),
            Ok(SocketOutcome::Completed(2000))
        );
    }
    test.provider.poll();
    let idents: Vec<u16> = (wire.to_host.lock().iter())
        .map(|frame| {
            let ethernet = EthernetFrame::new_checked(&frame[..]).unwrap();
            let ip = Ipv4Packet::new_checked(ethernet.payload()).unwrap();
            assert_eq!(
                usize::from(ip.total_len()),
                IPV4_HEADER_LEN + UDP_HEADER_LEN + 2000
            );
            assert!(!ip.dont_frag() && ip.verify_checksum());
            ip.ident()
        })
        .collect();
    assert!(
        matches!(idents[..], [first, second] if first != second),
        "{idents:?}"
    );
}

/// Leaves the stack's memory budget no room; returns how much it had.
fn fill_budget(test: &Test) -> usize {
    let mut stack = test.provider.0.stack.lock();
    let room = stack.sockets.room();
    stack.sockets.queued += room;
    room
}

/// A publishing of `port` to the clients of `source`, a host's.
fn publishing(protocol: IpProtocol, port: u16, source: [u8; 4]) -> Publishing {
    let sources = vec![Ipv4Cidr::new(Ipv4Address(source), 32).unwrap()];
    match protocol {
        IpProtocol::Tcp => Publishing {
            tcp: Served::Ports(vec![port]),
            tcp_sources: sources,
            ..Publishing::default()
        },
        _ => Publishing {
            udp: Served::Ports(vec![port]),
            udp_sources: sources,
            ..Publishing::default()
        },
    }
}

#[test]
fn publishing_without_a_device_leaves_the_buffer_budget_for_guest_connections() {
    let mut publishing = publishing(IpProtocol::Tcp, 80, HOST_GATEWAY_IPV4_ADDRESS.octets());
    publishing.tcp = Served::All;
    let test = Test::with(
        None,
        &BrokerCoreLimits::DEFAULT,
        publishing,
        &SocketPolicy::guest_network(),
    );
    let _listener = listener(&test, address([0; 4], 80), 4);
    test.provider.poll();
    assert_eq!(
        test.provider.0.stack.lock().sockets.room(),
        MAX_BUFFER_BYTES
    );
}

#[test]
fn a_published_port_serves_its_sources_clients() {
    check_tcp_ingress(false);
}

#[test]
fn direct_tcp_serves_only_admitted_clients_and_never_loopback_listeners() {
    check_tcp_ingress(true);
}

fn check_tcp_ingress(direct: bool) {
    let wire: &'static Wire = Box::leak(Box::default());
    let gateway = HOST_GATEWAY_IPV4_ADDRESS.octets();
    let mut publishing = publishing(IpProtocol::Tcp, 80, gateway);
    if direct {
        publishing.tcp = Served::All;
        publishing.inbound_interception = Some(InboundInterception {
            port: 15006,
            excluded_ports: vec![81],
        });
    }
    let policy = SocketPolicy::guest_network();
    let test = Test::with(Some(wire), &BrokerCoreLimits::DEFAULT, publishing, &policy);
    let mut host = Host::new(wire, &test.clock);
    let stranger = Ipv4Addr::new(10, 0, 2, 2);
    host.interface.update_ip_addrs(|addresses| {
        addresses.push(IpCidr::new(stranger.into(), 24)).unwrap();
    });
    let (other, excluded) = listener(&test, address([0, 0, 0, 0], 81), 4);
    let _loopback = listener(&test, address([127, 0, 0, 1], 82), 4);
    let (server, app) = listener(&test, address([0, 0, 0, 0], 80), 4);
    // A client of another source, or of a port not published, is reset; one right after another
    // finds the port listening.
    let clients = [
        (stranger, 80, false),
        (HOST_GATEWAY_IPV4_ADDRESS, 80, true),
        (HOST_GATEWAY_IPV4_ADDRESS, 81, direct),
        (HOST_GATEWAY_IPV4_ADDRESS, 82, false),
    ]
    .map(|(source, port, served)| {
        let mut client = tcp::Socket::new(
            RingBuffer::new(vec![0; 4096]),
            RingBuffer::new(vec![0; 4096]),
        );
        let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, port);
        client
            .connect(
                host.interface.context(),
                guest,
                (source, 40000u16.wrapping_add(port)),
            )
            .unwrap();
        (host.sockets.add(client), served)
    });
    let state = |host: &Host, client| host.sockets.get::<tcp::Socket>(client).state();
    pump(&test, &mut host, |host| {
        (clients.iter()).all(|&(client, _)| {
            matches!(
                state(host, client),
                tcp::State::Established | tcp::State::Closed
            )
        })
    });
    for (client, served) in clients {
        assert_eq!(state(&host, client) == tcp::State::Established, served);
    }
    pump(&test, &mut host, |_| {
        test.published(app)
            .is_some_and(|flags| flags.contains(ReadinessFlags::READ))
    });
    if direct {
        // Readiness follows the proxy even for completed handshakes.
        let (proxy, port) = listener(&test, address([0; 4], 15006), 4);
        assert_eq!(test.published(app), Some(ReadinessFlags::default()));
        assert_eq!(test.published(port), Some(ReadinessFlags::READ));
        assert!(matches!(
            core_socket::accept(&server, app, FileOpenFlags::NONE, test.sink.clone()),
            Err(BrokerError::WouldBlock)
        ));
        test.accept(&other, excluded);
        proxy.close_object_reference(port).unwrap();
        assert_eq!(test.published(app), Some(ReadinessFlags::READ));
    }
    let accepted = test.accept(&server, app);
    assert_eq!(
        (accepted.local_address, accepted.remote_address),
        (
            SocketAddrV4::new(GUEST_IPV4_ADDRESS, 80),
            SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 40080)
        )
    );
}

/// A UDP socket on a published port takes its sources' datagrams, and may answer them though
/// policy allows no such destination; as on Linux and the userland broker, one bound to the guest's
/// address takes no broadcast, and one on a port the broker chose is not published.
#[test]
fn a_published_udp_port_takes_its_sources_datagrams_and_may_answer_them() {
    let wire: &'static Wire = Box::leak(Box::default());
    let gateway = HOST_GATEWAY_IPV4_ADDRESS.octets();
    let publishing = Publishing {
        udp: Served::Ports((1..=u16::MAX).collect()),
        udp_sources: vec![Ipv4Cidr::new(Ipv4Address(gateway), 32).unwrap()],
        ..Publishing::default()
    };
    let policy = SocketPolicy::guest_network();
    let test = Test::with(Some(wire), &BrokerCoreLimits::DEFAULT, publishing, &policy);
    let process = test.process();
    let bind = |address| {
        let socket = test.socket(&process, SocketType::Datagram);
        let SocketOutcome::Completed(bound) = core_socket::bind(&process, socket, address).unwrap()
        else {
            panic!("bind failed");
        };
        (socket, bound.port())
    };
    let (exact, _) = bind(SocketAddrV4::new(GUEST_IPV4_ADDRESS, 53));
    let (wildcard, _) = bind(address([0, 0, 0, 0], 54));
    let (automatic, automatic_port) = bind(address([0, 0, 0, 0], 0));
    let (client, stranger) = (address(gateway, 5353), address([10, 0, 2, 2], 5353));
    let broadcast = [10, 0, 2, 255];
    for (source, destination, port) in [
        (stranger, GUEST_IPV4_ADDRESS.octets(), 53),
        (client, broadcast, 53),
        (client, GUEST_IPV4_ADDRESS.octets(), 53),
        (client, broadcast, 54),
        (client, GUEST_IPV4_ADDRESS.octets(), automatic_port),
    ] {
        let destination = address(destination, port);
        wire.to_guest.lock().push_back(udp_frame(
            wire,
            source,
            destination,
            alloc::format!("{destination}").as_bytes(),
        ));
        test.provider.poll();
    }
    let received = |socket| {
        let mut received = Vec::new();
        while let Ok(SocketOutcome::Completed(datagram)) =
            receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE)
        {
            received.push((
                alloc::string::String::from_utf8(datagram.data).unwrap(),
                datagram.source_address,
            ));
        }
        received
    };
    assert_eq!(received(exact), [("10.0.2.15:53".into(), client)]);
    assert_eq!(received(wildcard), [("10.0.2.255:54".into(), client)]);
    assert_eq!(received(automatic), []);
    let send = |destination| {
        core_socket::send_to(
            &process,
            exact,
            b"answer",
            SendFlags::NONE,
            Some(destination),
        )
    };
    assert_eq!(send(client), Ok(SocketOutcome::Completed(6)));
    assert_eq!(
        send(address(gateway, 5354)),
        Ok(SocketOutcome::Failed(SocketError::PolicyDenied))
    );
}

#[test]
fn direct_udp_distinguishes_a_bind_to_zero_from_an_implicit_bind() {
    let wire: &'static Wire = Box::leak(Box::default());
    let publishing = Publishing {
        udp: Served::All,
        udp_sources: vec![
            Ipv4Cidr::new(Ipv4Address(HOST_GATEWAY_IPV4_ADDRESS.octets()), 32).unwrap(),
        ],
        ..Publishing::default()
    };
    let test = Test::with(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        publishing,
        &anywhere(),
    );
    let process = test.process();
    let server = test.socket(&process, SocketType::Datagram);
    let client = test.socket(&process, SocketType::Datagram);
    let SocketOutcome::Completed(bound) =
        core_socket::bind(&process, server, address([0; 4], 0)).unwrap()
    else {
        panic!("bind failed")
    };
    send_to_host(&process, client, 53, b"query");
    let automatic = core_socket::status(&process, client)
        .unwrap()
        .local_address
        .unwrap();
    let allowed = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 5353);
    let denied = address([10, 0, 2, 2], 5353);
    for (source, port) in [
        (denied, bound.port()),
        (allowed, automatic.port()),
        (allowed, bound.port()),
    ] {
        let destination = SocketAddrV4::new(GUEST_IPV4_ADDRESS, port);
        wire.to_guest
            .lock()
            .push_back(udp_frame(wire, source, destination, b"request"));
        test.provider.poll();
    }
    let receive = |socket| receive_data_from(&process, socket, 100, ReceiveFromFlags::NONE);
    let SocketOutcome::Completed(request) = receive(server).unwrap() else {
        panic!("no request");
    };
    assert_eq!(request.source_address, allowed);
    assert_eq!(receive(client), Err(BrokerError::WouldBlock));
}

/// A TCP segment without data from `source` to the guest's `port`, as the host would send it.
fn tcp_frame(
    wire: &Wire,
    source: SocketAddrV4,
    port: u16,
    control: smoltcp::wire::TcpControl,
    seq: u32,
    ack: Option<u32>,
) -> Vec<u8> {
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{
        EthernetFrame, EthernetProtocol, EthernetRepr, Ipv4Packet, Ipv4Repr, TcpPacket, TcpRepr,
        TcpSeqNumber,
    };
    let tcp = TcpRepr {
        src_port: source.port(),
        dst_port: port,
        control,
        seq_number: TcpSeqNumber(i32::from_ne_bytes(seq.to_ne_bytes())),
        ack_number: ack.map(|ack| TcpSeqNumber(i32::from_ne_bytes(ack.to_ne_bytes()))),
        window_len: 4096,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let mut frame = vec![0; ETHERNET_HEADER_LEN + IPV4_HEADER_LEN + tcp.buffer_len()];
    EthernetRepr {
        src_addr: EthernetAddress([0x02, 0, 0, 0, 0, 0x01]),
        dst_addr: EthernetAddress(wire.mac()),
        ethertype: EthernetProtocol::Ipv4,
    }
    .emit(&mut EthernetFrame::new_unchecked(&mut frame));
    let caps = ChecksumCapabilities::default();
    Ipv4Repr {
        src_addr: *source.ip(),
        dst_addr: GUEST_IPV4_ADDRESS,
        next_header: smoltcp::wire::IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    }
    .emit(
        &mut Ipv4Packet::new_unchecked(&mut frame[ETHERNET_HEADER_LEN..]),
        &caps,
    );
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut frame[ETHERNET_HEADER_LEN + IPV4_HEADER_LEN..]),
        &(*source.ip()).into(),
        &GUEST_IPV4_ADDRESS.into(),
        &caps,
    );
    frame
}

/// Takes the TCP segments the guest sent the host: whether each is a reset, and its sequence
/// number.
fn tcp_to_host(wire: &Wire) -> Vec<(bool, u32)> {
    let segments = packets_to_host(wire)
        .into_iter()
        .filter(|(protocol, _)| *protocol == smoltcp::wire::IpProtocol::Tcp)
        .map(|(_, segment)| {
            let segment = smoltcp::wire::TcpPacket::new_checked(&segment[..]).unwrap();
            let seq = u32::from_ne_bytes(segment.seq_number().0.to_ne_bytes());
            (segment.rst(), seq)
        })
        .collect();
    wire.to_host.lock().clear();
    segments
}

/// A test whose guest listens on the published port 80, with `backlog`, for the host's clients,
/// and has a UDP socket on the published port 53; the guest knows the host's MAC.
fn published_listener(
    wire: &'static Wire,
    backlog: u32,
    before: impl FnOnce(&Test),
) -> (Test, Arc<BrokerProcess>, ObjectHandle) {
    let host = vec![Ipv4Cidr::new(Ipv4Address(HOST_GATEWAY_IPV4_ADDRESS.octets()), 32).unwrap()];
    let publishing = Publishing {
        tcp: Served::Ports(vec![80]),
        udp: Served::Ports(vec![53]),
        tcp_sources: host.clone(),
        udp_sources: host,
        inbound_interception: None,
    };
    let policy = SocketPolicy::guest_network();
    let test = Test::with(Some(wire), &BrokerCoreLimits::DEFAULT, publishing, &policy);
    before(&test);
    let (server, listener) = listener(&test, address([0, 0, 0, 0], 80), backlog);
    wire.to_guest.lock().push_back(arp_request(wire));
    test.provider.poll();
    wire.to_host.lock().clear();
    (test, server, listener)
}

/// A client reset mid-handshake is dropped, and the socket that smoltcp makes listen again takes no
/// other client as it; one reset once connected is accepted, reset, as on Linux.
#[test]
fn a_reset_client_is_accepted_only_once_connected() {
    use smoltcp::wire::TcpControl;
    let wire: &'static Wire = Box::leak(Box::default());
    let (test, server, listener) = published_listener(wire, 4, |_| {});
    let accept = || core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone());
    let (reset, next) = (40000, 40001);
    let segment = |port, control, seq, ack| {
        let client = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, port);
        wire.to_guest
            .lock()
            .push_back(tcp_frame(wire, client, 80, control, seq, ack));
    };
    // In one run.
    segment(reset, TcpControl::Syn, 1000, None);
    segment(reset, TcpControl::Rst, 1001, None);
    segment(next, TcpControl::Syn, 2000, None);
    test.provider.poll();
    assert!(matches!(accept(), Err(BrokerError::WouldBlock)));
    let [(false, isn)] = tcp_to_host(wire)[..] else {
        panic!("no SYN-ACK");
    };
    segment(next, TcpControl::None, 2001, Some(isn.wrapping_add(1)));
    segment(next, TcpControl::Rst, 2001, None);
    test.provider.poll();
    let Ok(SocketOutcome::Completed(accepted)) = accept() else {
        panic!("accept failed");
    };
    let next = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, next);
    assert_eq!(accepted.remote_address, next);
    assert_eq!(
        receive(&server, accepted.handle, 8),
        Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
    );
}

/// A client's retransmitted SYN, which the port's new listening socket may take ahead of the
/// client's own, neither resets the client nor takes its place; nor does that socket take the
/// client's reset.
#[test]
fn a_retransmitted_syn_is_not_another_client() {
    use smoltcp::wire::TcpControl;
    let wire: &'static Wire = Box::leak(Box::default());
    // A slot freed ahead of the listening socket, which its successor takes.
    let mut ahead = None;
    let (test, server, listener) = published_listener(wire, 1, |test| {
        let process = test.process();
        let socket = test.socket(&process, SocketType::Datagram);
        let bound = address([0, 0, 0, 0], 5000);
        assert_eq!(
            core_socket::bind(&process, socket, bound),
            Ok(SocketOutcome::Completed(bound))
        );
        ahead = Some((process, socket));
    });
    let (process, socket) = ahead.unwrap();
    process.close_object_reference(socket).unwrap();
    let client = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 40000);
    let arrive = |control, seq, ack| {
        wire.to_guest
            .lock()
            .push_back(tcp_frame(wire, client, 80, control, seq, ack));
        test.provider.poll();
    };
    arrive(TcpControl::Syn, 1000, None);
    let [(false, isn)] = tcp_to_host(wire)[..] else {
        panic!("no SYN-ACK");
    };
    assert!(listening_ahead_of(&test, client));
    // Its SYN-ACK lost.
    arrive(TcpControl::Syn, 1000, None);
    assert!(tcp_to_host(wire).iter().all(|&(reset, _)| !reset));
    arrive(TcpControl::None, 1001, Some(isn.wrapping_add(1)));
    let SocketOutcome::Completed(accepted) =
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
    else {
        panic!("accept failed");
    };
    assert_eq!(accepted.remote_address, client);
    arrive(TcpControl::Rst, 1001, None);
    assert_eq!(
        receive(&server, accepted.handle, 10),
        Ok(SocketOutcome::Failed(SocketError::ConnectionReset))
    );
}

/// The buffers of a handshake that times out make room for what waits, as reaping does.
#[test]
fn an_expired_handshake_wakes_waiting_datagram_readers() {
    use smoltcp::wire::TcpControl;
    let wire: &'static Wire = Box::leak(Box::default());
    let (test, _server, _listener) = published_listener(wire, 4, |_| {});
    let process = test.process();
    let socket = test.socket(&process, SocketType::Datagram);
    let bound = address([0, 0, 0, 0], 53);
    assert_eq!(
        core_socket::bind(&process, socket, bound),
        Ok(SocketOutcome::Completed(bound))
    );
    let client = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 40000);
    wire.to_guest
        .lock()
        .push_back(tcp_frame(wire, client, 80, TcpControl::Syn, 1000, None));
    test.provider.poll();
    // Only the handshake's end can free room.
    fill_budget(&test);
    let guest = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 53);
    wire.to_guest
        .lock()
        .push_back(udp_frame(wire, client, guest, b"late"));
    test.provider.poll();
    let readable = || {
        test.published(socket)
            .is_some_and(|flags| flags.contains(ReadinessFlags::READ))
    };
    assert!(!readable());
    test.clock.advance(CONNECT_TIMEOUT);
    test.provider.poll();
    assert!(readable());
}

/// Whether the listening socket comes ahead of `client`'s, so that smoltcp gives it the client's
/// segments first.
fn listening_ahead_of(test: &Test, client: SocketAddrV4) -> bool {
    let stack = test.provider.0.stack.lock();
    let find = |client: Option<SocketAddrV4>| {
        (stack.sockets.set.iter())
            .find(|(_, socket)| {
                tcp::Socket::downcast(socket).is_some_and(|socket| match client {
                    None => socket.state() == tcp::State::Listen,
                    Some(client) => socket.remote_endpoint().map(socket_address) == Some(client),
                })
            })
            .map(|(handle, _)| handle)
            .expect("the socket exists")
    };
    find(None) < find(Some(client))
}

/// Sends the guest's port 80 a segment from the host's `port`, and runs the stack.
fn from_client(
    test: &Test,
    wire: &Wire,
    port: u16,
    control: smoltcp::wire::TcpControl,
    seq: u32,
    ack: Option<u32>,
) {
    let client = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, port);
    wire.to_guest
        .lock()
        .push_back(tcp_frame(wire, client, 80, control, seq, ack));
    test.provider.poll();
}

/// Connects the host's `port` to the guest's port 80, from sequence number 1000.
fn handshake(test: &Test, wire: &Wire, port: u16) {
    use smoltcp::wire::TcpControl;
    tcp_to_host(wire);
    from_client(test, wire, port, TcpControl::Syn, 1000, None);
    let [(false, isn)] = tcp_to_host(wire)[..] else {
        panic!("no SYN-ACK");
    };
    from_client(
        test,
        wire,
        port,
        TcpControl::None,
        1001,
        Some(isn.wrapping_add(1)),
    );
}

fn inbound_test(wire: &'static Wire, limits: &BrokerCoreLimits) -> Test {
    let mut publishing = publishing(IpProtocol::Tcp, 80, HOST_GATEWAY_IPV4_ADDRESS.octets());
    publishing.inbound_interception = Some(InboundInterception {
        port: 15006,
        excluded_ports: vec![],
    });
    let test = Test::with(
        Some(wire),
        limits,
        publishing,
        &SocketPolicy::guest_network(),
    );
    wire.to_guest.lock().push_back(arp_request(wire));
    test.provider.poll();
    test
}

#[test]
fn inbound_proxy_rotates_queues_and_leaves_guest_connections_with_the_app() {
    let wire = Box::leak(Box::default());
    let test = inbound_test(wire, &BrokerCoreLimits::DEFAULT);
    let (server, app) = listener(&test, address([0; 4], 80), 4);
    let (proxy, port) = listener(&test, address([0; 4], 15006), 4);
    handshake(&test, wire, 40000);
    handshake(&test, wire, 40001);
    let destination = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 80);
    let own = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 15006);
    for address in [destination, own] {
        let socket = test.socket(&proxy, SocketType::Stream);
        assert_eq!(
            core_socket::connect(&proxy, socket, address),
            Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
        );
    }
    let internal = test.accept(&server, app);
    assert_eq!(*internal.remote_address.ip(), GUEST_IPV4_ADDRESS);
    let external = test.accept(&proxy, port);
    assert_eq!(
        external.remote_address,
        SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 40000)
    );
    assert_eq!(
        external.local_address,
        SocketAddrV4::new(GUEST_IPV4_ADDRESS, 15006)
    );
    assert_eq!(
        core_socket::get_option(
            &proxy,
            external.handle,
            SocketOptionName::OriginalDestination
        ),
        Ok(SocketOptionValue::OriginalDestination(Some(destination)))
    );
    let direct = test.accept(&proxy, port);
    assert_eq!(direct.local_address, own);
    assert_eq!(
        core_socket::get_option(&proxy, direct.handle, SocketOptionName::OriginalDestination),
        Ok(SocketOptionValue::OriginalDestination(None))
    );
    assert_eq!(test.accept(&proxy, port).remote_address.port(), 40001);
    assert_eq!(test.published(port), Some(ReadinessFlags::default()));
}

#[test]
fn a_proxy_at_quota_accepts_its_already_charged_connection() {
    let wire = Box::leak(Box::default());
    let test = inbound_test(wire, &BrokerCoreLimits::new_with_all_limits(4096, 0, 64, 3));
    let _app = listener(&test, address([0; 4], 80), 2);
    let (proxy, port) = listener(&test, address([0; 4], 15006), 2);
    // The listener, connector and queued peer fill the proxy's quota.
    let connector = test.socket(&proxy, SocketType::Stream);
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 15006);
    assert_eq!(
        core_socket::connect(&proxy, connector, local),
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    );
    handshake(&test, wire, 40000);
    let own = test.accept(&proxy, port);
    assert_eq!(own.local_address, local);
    assert!(matches!(
        core_socket::accept(&proxy, port, FileOpenFlags::NONE, test.sink.clone()),
        Err(BrokerError::ResourceExhausted)
    ));
    proxy.close_object_reference(own.handle).unwrap();
    assert_eq!(test.accept(&proxy, port).remote_address.port(), 40000);
}

#[test]
fn inbound_clients_and_proxy_connections_have_independent_backlogs() {
    use smoltcp::wire::TcpControl;
    let wire = Box::leak(Box::default());
    let test = inbound_test(wire, &BrokerCoreLimits::DEFAULT);
    let _app = listener(&test, address([0; 4], 80), 2);
    let (proxy, port) = listener(&test, address([0; 4], 15006), 4);
    let connect = || {
        let upstream = test.socket(&proxy, SocketType::Stream);
        core_socket::connect(&proxy, upstream, address(GUEST_IPV4_ADDRESS.octets(), 80))
    };
    let connected = Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected));
    let refused = Ok(SocketOutcome::Failed(SocketError::ConnectionRefused));
    // One waits for the proxy, one never completes its handshake.
    handshake(&test, wire, 40000);
    from_client(&test, wire, 40001, TcpControl::Syn, 1000, None);
    assert!(matches!(tcp_to_host(wire)[..], [(false, _)]));
    assert_eq!(connect(), connected);
    from_client(&test, wire, 40002, TcpControl::Syn, 1000, None);
    assert_eq!(tcp_to_host(wire), []);
    assert_eq!(connect(), connected);
    assert_eq!(connect(), refused);
    test.accept(&proxy, port);
    from_client(&test, wire, 40002, TcpControl::Syn, 1000, None);
    assert!(matches!(tcp_to_host(wire)[..], [(false, _)]));
}

/// As Linux, a SYN beyond the backlog is dropped, for its client to send again; a client of a
/// listener that closes before accepting it is reset.
#[test]
fn clients_beyond_the_backlog_wait_and_unaccepted_ones_are_reset() {
    use smoltcp::wire::TcpControl;
    let wire: &'static Wire = Box::leak(Box::default());
    let (test, server, listener) = published_listener(wire, 1, |_| {});
    handshake(&test, wire, 40000);
    from_client(&test, wire, 40001, TcpControl::Syn, 1000, None);
    assert_eq!(tcp_to_host(wire), []);
    assert!(matches!(
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()),
        Ok(SocketOutcome::Completed(_))
    ));
    handshake(&test, wire, 40001);
    server.close_object_reference(listener).unwrap();
    test.provider.poll();
    assert!(matches!(tcp_to_host(wire)[..], [(true, _)]));
}

/// As beyond the backlog, a SYN beyond the memory budget is dropped, for its client to send again;
/// the next once there is room is taken.
#[test]
fn syns_beyond_the_memory_budget_are_dropped() {
    use smoltcp::wire::TcpControl;
    let wire: &'static Wire = Box::leak(Box::default());
    let (test, _server, _listener) = published_listener(wire, 4, |_| {});
    let room = fill_budget(&test);
    // The listening socket made before takes its client.
    from_client(&test, wire, 40000, TcpControl::Syn, 1000, None);
    assert!(matches!(tcp_to_host(wire)[..], [(false, _)]));
    for port in [40001, 40002] {
        from_client(&test, wire, port, TcpControl::Syn, 1000, None);
        assert_eq!(tcp_to_host(wire), [], "{port}");
    }
    test.provider.0.stack.lock().sockets.queued -= room;
    test.provider.poll();
    from_client(&test, wire, 40003, TcpControl::Syn, 1000, None);
    assert!(matches!(tcp_to_host(wire)[..], [(false, _)]));
}

/// The resets of clients a published port refused, which cannot go out yet, go first beyond the
/// bound on connections finishing, before those the guest closed.
#[test]
fn refused_clients_leave_the_guest_s_closes_to_finish() {
    use smoltcp::wire::TcpControl;
    let wire: &'static Wire = Box::leak(Box::default());
    let gateway = HOST_GATEWAY_IPV4_ADDRESS.octets();
    let publishing = publishing(IpProtocol::Tcp, 80, gateway);
    let test = Test::with(
        Some(wire),
        &BrokerCoreLimits::DEFAULT,
        publishing,
        &anywhere(),
    );
    let mut host = Host::new(wire, &test.clock);
    let (process, connection) = echo_connection(&test, &mut host);
    let _listener = listener(&test, address([0, 0, 0, 0], 80), 4);
    // Nothing goes out any more: the close waits to send its FIN, the refusals their resets.
    *wire.budget.lock() = Some(0);
    process.close_object_reference(connection).unwrap();
    let finishing = {
        let stack = test.provider.0.stack.lock();
        assert_eq!(stack.closing.len(), 1);
        stack.closing[0].handle
    };
    for port in 0..=u16::try_from(MAX_CLOSING).unwrap() {
        let stranger = SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 2), 40000 + port);
        wire.to_guest
            .lock()
            .push_back(tcp_frame(wire, stranger, 80, TcpControl::Syn, 1000, None));
        test.provider.poll();
    }
    let stack = test.provider.0.stack.lock();
    assert!(stack.closing.len() <= MAX_CLOSING);
    let state = stack.sockets.set.get::<tcp::Socket>(finishing).state();
    assert_eq!(state, tcp::State::FinWait1);
}

/// A client accepted long after its handshake times out counting from when it was last heard from,
/// as smoltcp does, not at once.
#[test]
fn a_client_accepted_late_times_out_from_when_it_was_heard() {
    let wire: &'static Wire = Box::leak(Box::default());
    let (test, server, listener) = published_listener(wire, 4, |_| {});
    handshake(&test, wire, 40000);
    test.clock.advance(Duration::from_mins(16));
    // Else the guest sends nothing, so times nothing out.
    wire.to_guest.lock().push_back(arp_request(wire));
    test.provider.poll();
    let SocketOutcome::Completed(accepted) =
        core_socket::accept(&server, listener, FileOpenFlags::NONE, test.sink.clone()).unwrap()
    else {
        panic!("accept failed");
    };
    // Arms the timeout.
    core_socket::set_option(
        &server,
        accepted.handle,
        litebox_broker_protocol::socket::SocketOptionValue::KeepAlive(true),
    )
    .unwrap();
    test.clock.advance(Duration::from_millis(1));
    test.provider.poll();
    assert_eq!(
        receive(&server, accepted.handle, 8),
        Err(BrokerError::WouldBlock)
    );
}

/// A SYN dropped silently leaves the listening socket that took it its buffers, which the next
/// client then takes, though the memory budget has no room for another.
#[test]
fn a_dropped_syn_leaves_the_listening_socket_its_buffers() {
    use smoltcp::wire::TcpControl;
    let wire: &'static Wire = Box::leak(Box::default());
    // A slot freed ahead of the listening socket, which its successor takes, ahead of the client.
    let mut ahead = None;
    let (test, _server, _listener) = published_listener(wire, 4, |test| {
        let process = test.process();
        let socket = test.socket(&process, SocketType::Datagram);
        let bound = address([0, 0, 0, 0], 5000);
        assert_eq!(
            core_socket::bind(&process, socket, bound),
            Ok(SocketOutcome::Completed(bound))
        );
        ahead = Some((process, socket));
    });
    let (process, socket) = ahead.unwrap();
    process.close_object_reference(socket).unwrap();
    from_client(&test, wire, 40000, TcpControl::Syn, 1000, None);
    tcp_to_host(wire);
    let first = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 40000);
    assert!(listening_ahead_of(&test, first));
    fill_budget(&test);
    // In one run: the first client's SYN again, which the listening socket takes and drops, then
    // another client's.
    for port in [40000, 40001] {
        let client = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, port);
        wire.to_guest
            .lock()
            .push_back(tcp_frame(wire, client, 80, TcpControl::Syn, 1000, None));
    }
    test.provider.poll();
    assert!(matches!(tcp_to_host(wire)[..], [(false, _)]));
}
