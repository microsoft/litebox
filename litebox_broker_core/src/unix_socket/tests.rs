// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use crate::fs::in_mem::InMem;
use crate::fs::inode_allocator::InodeAllocators;
use crate::fs::resolver::Resolver;
use crate::readiness::tests::TestReadinessSink;
use crate::test_platform::TestPlatform;
use crate::test_support::{TestBrokerBuilder, install_fds_with_sink as install, write_fd};
use crate::{CallerCredential, PolicyEngine};
use litebox_broker_protocol::fd::FdIoTarget;
use litebox_broker_protocol::unix_socket::MAX_UNIX_SOCKET_TRANSFER_SIZE;
use std::vec;

const USER: FileUser = FileUser::ROOT;

fn handle_of(process: &BrokerProcess, fd: GuestFd) -> ObjectHandle {
    process.fd_handle(fd).unwrap()
}

fn create(
    process: &BrokerProcess,
    kind: SocketType,
    flags: FileOpenFlags,
    sink: &Arc<dyn ReadinessSink>,
) -> Result<GuestFd> {
    let handle = super::create(process, kind, flags, sink)?;
    Ok(install(process, [(handle, FdKind::Unix(kind))], sink)[0])
}

fn create_pair(
    process: &BrokerProcess,
    kind: SocketType,
    flags: FileOpenFlags,
    sink: &Arc<dyn ReadinessSink>,
) -> Result<(GuestFd, GuestFd)> {
    let (first, second) = super::create_pair(process, kind, flags, sink)?;
    let [first, second] = install(
        process,
        [(first, FdKind::Unix(kind)), (second, FdKind::Unix(kind))],
        sink,
    );
    Ok((first, second))
}

fn open_file(process: &BrokerProcess, fd: GuestFd) -> Result<OpenFile> {
    process.initial_task()?.io_target(fd.into())
}

fn listen(process: &BrokerProcess, fd: GuestFd, backlog: u32) -> Result<UnixSocketResult<()>> {
    let file = open_file(process, fd)?;
    Ok(super::listen(
        &Lease::new(&file, ObjectRights::WRITE)?.socket,
        backlog,
    ))
}

fn connect(
    process: &BrokerProcess,
    fd: GuestFd,
    address: &UnixSocketName,
    user: FileUser,
) -> Result<UnixSocketResult<()>> {
    let file = open_file(process, fd)?;
    super::connect(
        &process.initial_task()?,
        &Lease::new(&file, ObjectRights::WRITE)?,
        address,
        user,
    )
}

fn send(
    process: &BrokerProcess,
    fd: GuestFd,
    address: Option<&UnixSocketName>,
    fds: &[GuestFd],
    data: &[u8],
) -> Result<UnixSocketResult<usize>> {
    if data.len() > MAX_UNIX_SOCKET_TRANSFER_SIZE as usize {
        return Err(BrokerError::ResourceExhausted);
    }
    let file = open_file(process, fd)?;
    let lease = Lease::new(&file, ObjectRights::WRITE)?;
    let process = process.initial_task()?;
    let mut carrying = match Carrying::new(&process, fds)? {
        Ok(carrying) => carrying,
        Err(error) => return Ok(Err(error)),
    };
    super::send(&process, &lease, address, &mut carrying, &data, USER, false)
}

fn shutdown(
    process: &BrokerProcess,
    fd: GuestFd,
    mode: ShutdownMode,
) -> Result<UnixSocketResult<()>> {
    let file = open_file(process, fd)?;
    super::shutdown(&Lease::new(&file, ObjectRights::WRITE)?.socket, mode).map(Ok)
}

fn name(
    process: &BrokerProcess,
    fd: GuestFd,
    peer: bool,
) -> Result<UnixSocketResult<UnixSocketName>> {
    let file = open_file(process, fd)?;
    Ok(super::name(
        &Lease::new(&file, ObjectRights::WAIT | ObjectRights::WRITE)?.socket,
        peer,
    ))
}

struct ReceivedObjects {
    objects: Vec<GuestFd>,
    objects_truncated: bool,
}

fn receive_objects(
    process: &BrokerProcess,
    fd: GuestFd,
    data: &mut Vec<u8>,
    options: ReceiveOptions,
    sink: &Arc<dyn ReadinessSink>,
) -> ReceivedObjects {
    let file = open_file(process, fd).unwrap();
    let lease = Lease::new(&file, ObjectRights::WAIT).unwrap();
    let (received, delivery) = super::receive(&lease, data, options).unwrap().unwrap();
    let (objects, objects_truncated) = delivery.install(
        &process.initial_task().unwrap(),
        options,
        ObjectRights::all(),
        sink,
    );
    data.truncate(received.received);
    ReceivedObjects {
        objects: objects.into_iter().map(|fd| fd.fd).collect(),
        objects_truncated,
    }
}

/// A receive's result with its bytes.
#[derive(Debug, Default, PartialEq, Eq)]
struct Message {
    data: Vec<u8>,
    length: usize,
    source: Option<UnixSocketName>,
}

fn receive_message(
    process: &BrokerProcess,
    fd: GuestFd,
    capacity: u32,
    peek: bool,
    source: bool,
    nonblocking: bool,
) -> Result<UnixSocketResult<Message>> {
    let mut data = vec![0; capacity as usize];
    let file = open_file(process, fd)?;
    let lease = Lease::new(&file, ObjectRights::WAIT)?;
    let options = ReceiveOptions {
        peek,
        source,
        nonblocking,
        ..Default::default()
    };
    Ok(
        super::receive(&lease, &mut data, options)?.map(|(received, delivery)| {
            delivery.abandon(&process.core.unix_sockets);
            data.truncate(received.received);
            Message {
                data,
                length: received.length,
                source: received.source,
            }
        }),
    )
}

struct Fixture {
    process: Arc<BrokerProcess>,
    /// Another process on the same broker.
    other: Arc<BrokerProcess>,
    sink: Arc<TestReadinessSink>,
    readiness_sink: Arc<dyn ReadinessSink>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_limits(BrokerCoreLimits::DEFAULT)
    }

    fn with_limits(limits: BrokerCoreLimits) -> Self {
        Self::build(limits, ObjectRights::all())
    }

    fn with_rights(rights: ObjectRights) -> Self {
        Self::build(BrokerCoreLimits::DEFAULT, rights)
    }

    fn build(limits: BrokerCoreLimits, rights: ObjectRights) -> Self {
        let fs = Resolver::<TestPlatform, _>::new(InMem::<TestPlatform>::new(
            InodeAllocators::new().next(),
        ));
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(rights))
            .with_limits(limits)
            .with_file_service(Arc::new(fs))
            .build()
            .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let other = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let sink = Arc::new(TestReadinessSink::default());
        Self {
            process,
            other,
            readiness_sink: sink.clone(),
            sink,
        }
    }

    fn create(&self, socket_type: SocketType) -> GuestFd {
        create(
            &self.process,
            socket_type,
            FileOpenFlags::NONE,
            &self.readiness_sink,
        )
        .unwrap()
    }

    fn pair(&self, socket_type: SocketType) -> (GuestFd, GuestFd) {
        create_pair(
            &self.process,
            socket_type,
            FileOpenFlags::NONE,
            &self.readiness_sink,
        )
        .unwrap()
    }

    fn bind(&self, fd: GuestFd, address: &UnixSocketName) -> UnixSocketResult<()> {
        let file = open_file(&self.process, fd).unwrap();
        super::bind(
            &self.process.initial_task().unwrap(),
            &Lease::new(&file, ObjectRights::WRITE).unwrap().socket,
            address.clone(),
            USER,
            FileMode::RWXU,
        )
        .unwrap()
    }

    fn listener(&self, address: &UnixSocketName, backlog: u32) -> GuestFd {
        self.typed_listener(SocketType::Stream, address, backlog)
    }

    fn typed_listener(
        &self,
        socket_type: SocketType,
        address: &UnixSocketName,
        backlog: u32,
    ) -> GuestFd {
        let listener = self.create(socket_type);
        self.bind(listener, address).unwrap();
        listen(&self.process, listener, backlog).unwrap().unwrap();
        listener
    }

    fn connect(&self, fd: GuestFd, address: &UnixSocketName) -> Result<UnixSocketResult<()>> {
        connect(&self.process, fd, address, USER)
    }

    fn accept(&self, listener: GuestFd) -> Result<UnixSocketResult<GuestFd>> {
        let process = self.process.initial_task()?;
        match process.accept_unix_fd(
            process
                .io_target(litebox_broker_protocol::fd::SocketTarget::Number(listener).into())?,
            FileOpenFlags::NONE,
            None,
            false,
            &self.readiness_sink,
        )? {
            FdResponse::Installed { first, .. } => Ok(Ok(first)),
            FdResponse::UnixFailed(error) => Ok(Err(error)),
            FdResponse::SocketWouldBlock { retry, .. } => {
                process.cancel_fd_io(retry)?;
                Err(BrokerError::WouldBlock)
            }
            response => panic!("unexpected accept response {response:?}"),
        }
    }

    fn send(&self, fd: GuestFd, data: &[u8]) -> Result<UnixSocketResult<usize>> {
        send(&self.process, fd, None, &[], data)
    }

    fn send_to(
        &self,
        fd: GuestFd,
        address: &UnixSocketName,
        data: &[u8],
    ) -> Result<UnixSocketResult<usize>> {
        send(&self.process, fd, Some(address), &[], data)
    }

    fn send_objects(
        process: &BrokerProcess,
        fd: GuestFd,
        data: &[u8],
        objects: &[GuestFd],
    ) -> UnixSocketResult<usize> {
        send(process, fd, None, objects, data).unwrap()
    }

    fn receive_objects(
        &self,
        process: &BrokerProcess,
        fd: GuestFd,
        capacity: usize,
        max_fds: u32,
        peek: bool,
    ) -> (Vec<u8>, ReceivedObjects) {
        let mut data = vec![0; capacity];
        let options = ReceiveOptions {
            peek,
            nonblocking: true,
            max_fds,
            ..Default::default()
        };
        let received = receive_objects(process, fd, &mut data, options, &self.readiness_sink);
        (data, received)
    }

    /// Creates a pipe and returns its write end and its read end.
    fn pipe(&self) -> (GuestFd, GuestFd) {
        let (read, write) = crate::pipe::create(&self.process, 16, 1, FileOpenFlags::NONE).unwrap();
        let [write, read] = install(
            &self.process,
            [(write, FdKind::PipeWrite), (read, FdKind::PipeRead)],
            &self.readiness_sink,
        );
        (write, read)
    }

    /// Returns the number of references in flight.
    fn references(&self) -> usize {
        self.process
            .core
            .unix_sockets
            .references
            .load(Ordering::Relaxed)
    }

    fn receive(&self, fd: GuestFd, capacity: u32) -> Result<UnixSocketResult<Message>> {
        receive_message(&self.process, fd, capacity, false, true, false)
    }

    fn receive_data(&self, fd: GuestFd, capacity: u32) -> Vec<u8> {
        self.receive(fd, capacity).unwrap().unwrap().data
    }

    fn readiness(&self, fd: GuestFd) -> ReadinessFlags {
        self.process
            .check_readiness(handle_of(&self.process, fd))
            .unwrap()
    }

    fn hung_up(&self, fd: GuestFd) -> bool {
        self.readiness(fd).contains(ReadinessFlags::HANGUP)
    }

    fn take_republished(&self) -> Vec<GuestFd> {
        let events = core::mem::take(&mut *self.sink.republished.lock().unwrap());
        self.process
            .initial_task()
            .unwrap()
            .open_fds()
            .into_iter()
            .filter_map(|(fd, _)| {
                events
                    .iter()
                    .any(|(handle, _)| *handle == handle_of(&self.process, fd))
                    .then_some(fd)
            })
            .collect()
    }

    fn close(&self, fd: GuestFd) {
        self.process.initial_task().unwrap().close_fd(fd).unwrap();
    }

    /// Returns the broker-wide and process charges for queued bytes.
    fn queued(&self) -> (usize, usize) {
        (
            *self.process.core.unix_sockets.queued.lock(),
            self.process.unix_socket_bytes.load(Ordering::Relaxed),
        )
    }

    fn socket(&self, fd: GuestFd) -> Weak<Socket> {
        let (object, _) = self.process.initial_task().unwrap().fd_object(fd).unwrap();
        Arc::downgrade(&object.read().as_unix_socket().unwrap().socket)
    }

    /// Repeats `operation` while it would block.
    fn retry<T>(operation: impl Fn() -> Result<T>) -> T {
        loop {
            match operation() {
                Err(BrokerError::WouldBlock) => std::thread::yield_now(),
                result => break result.unwrap(),
            }
        }
    }
}

/// How long tests wait for another thread before failing.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long tests give another thread to finish early, when it must not.
const GRACE: std::time::Duration = std::time::Duration::from_millis(100);

/// Waits until `condition` holds, or fails after [`TIMEOUT`].
fn wait_until(condition: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + TIMEOUT;
    while !condition() {
        assert!(std::time::Instant::now() < deadline, "timed out waiting");
        std::thread::yield_now();
    }
}

fn path(path: &str) -> UnixSocketName {
    UnixSocketName::Path(path.as_bytes().to_vec())
}

fn abstract_name(name: &[u8]) -> UnixSocketName {
    UnixSocketName::Abstract(name.to_vec())
}

#[test]
fn stream_pairs_carry_bytes_in_both_directions() {
    let fixture = Fixture::new();
    let (first, second) = fixture.pair(SocketType::Stream);
    assert!(!fixture.readiness(second).contains(ReadinessFlags::READ));
    assert_eq!(fixture.send(first, b"hello").unwrap(), Ok(5));
    assert!(fixture.take_republished().contains(&second));
    assert!(fixture.readiness(second).contains(ReadinessFlags::READ));

    let peeked = receive_message(&fixture.process, second, 3, true, true, false)
        .unwrap()
        .unwrap();
    assert_eq!(peeked.data, b"hel");
    assert_eq!(peeked.source, Some(UnixSocketName::Unnamed));
    assert_eq!(fixture.receive_data(second, 3), b"hel");
    assert_eq!(fixture.receive_data(second, 10), b"lo");
    assert_eq!(fixture.receive(second, 10), Err(BrokerError::WouldBlock));
    assert_eq!(fixture.send(first, b""), Ok(Ok(0)));

    assert_eq!(fixture.send(second, b"back").unwrap(), Ok(4));
    assert_eq!(fixture.receive_data(first, 10), b"back");
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn path_listeners_accept_connections_with_names() {
    let fixture = Fixture::new();
    let address = path("/server");
    let listener = fixture.listener(&address, 8);
    assert_eq!(fixture.readiness(listener), ReadinessFlags::default());

    let client = fixture.create(SocketType::Stream);
    fixture.bind(client, &abstract_name(b"client")).unwrap();
    assert_eq!(fixture.accept(listener), Err(BrokerError::WouldBlock));
    assert_eq!(fixture.connect(client, &address).unwrap(), Ok(()));
    assert!(fixture.take_republished().contains(&listener));
    assert!(fixture.readiness(listener).contains(ReadinessFlags::READ));
    assert_eq!(
        fixture.connect(client, &address).unwrap(),
        Err(UnixSocketError::AlreadyConnected)
    );

    let server = fixture.accept(listener).unwrap().unwrap();
    assert_eq!(
        name(&fixture.process, server, false).unwrap(),
        Ok(address.clone())
    );
    assert_eq!(
        name(&fixture.process, server, true).unwrap(),
        Ok(UnixSocketName::Abstract(b"client".to_vec()))
    );
    assert_eq!(
        name(&fixture.process, client, true).unwrap(),
        Ok(address.clone())
    );
    assert_eq!(
        name(&fixture.process, listener, true).unwrap(),
        Err(UnixSocketError::NotConnected)
    );

    assert_eq!(fixture.send(client, b"ping").unwrap(), Ok(4));
    let received = fixture.receive(server, 16).unwrap().unwrap();
    assert_eq!(received.data, b"ping");
    assert_eq!(
        received.source,
        Some(UnixSocketName::Abstract(b"client".to_vec()))
    );
    assert_eq!(fixture.send(server, b"pong").unwrap(), Ok(4));
    assert_eq!(fixture.receive_data(client, 16), b"pong");
}

#[test]
fn path_names_stay_taken_until_unlinked() {
    let fixture = Fixture::new();
    let address = path("/server");
    let listener = fixture.listener(&address, 8);
    let other = fixture.create(SocketType::Stream);
    assert_eq!(
        fixture.bind(other, &address),
        Err(UnixSocketError::AddressInUse)
    );
    assert_eq!(
        fixture.bind(listener, &path("/again")),
        Err(UnixSocketError::InvalidArgument)
    );

    fixture.close(listener);
    let client = fixture.create(SocketType::Stream);
    assert_eq!(
        fixture.connect(client, &address).unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );
    assert_eq!(
        fixture.bind(other, &address),
        Err(UnixSocketError::AddressInUse)
    );
    crate::fs::unlink(&fixture.process, None, "/server", USER)
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture.connect(client, &address).unwrap(),
        Err(UnixSocketError::File(FileError::NoSuchFileOrDirectory))
    );
    assert_eq!(fixture.bind(other, &address), Ok(()));
    assert_eq!(
        fixture.connect(client, &path("/")).unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );
}

#[test]
fn abstract_names_are_released_on_close() {
    let fixture = Fixture::new();
    let address = abstract_name(b"name");
    let first = fixture.create(SocketType::Datagram);
    let second = fixture.create(SocketType::Datagram);
    assert_eq!(fixture.bind(first, &address), Ok(()));
    assert_eq!(
        fixture.bind(second, &address),
        Err(UnixSocketError::AddressInUse)
    );
    fixture.close(first);
    assert_eq!(fixture.bind(second, &address), Ok(()));
}

#[test]
fn abstract_names_are_held_per_socket_type() {
    let fixture = Fixture::new();
    let address = abstract_name(b"name");
    let datagram = fixture.create(SocketType::Datagram);
    assert_eq!(fixture.bind(datagram, &address), Ok(()));
    let client = fixture.create(SocketType::Stream);
    assert_eq!(
        fixture.connect(client, &address).unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );

    let listener = fixture.listener(&address, 1);
    assert_eq!(fixture.connect(client, &address).unwrap(), Ok(()));
    assert!(fixture.accept(listener).unwrap().is_ok());
    let sender = fixture.create(SocketType::Datagram);
    assert_eq!(fixture.send_to(sender, &address, b"x").unwrap(), Ok(1));
    assert_eq!(fixture.receive_data(datagram, 1), b"x");
}

#[test]
fn path_connections_require_write_permission() {
    let fixture = Fixture::new();
    let address = path("/server");
    let listener = fixture.listener(&address, 1);
    let other = FileUser {
        user: 1000,
        group: 1000,
    };
    let client = fixture.create(SocketType::Stream);
    assert_eq!(
        connect(&fixture.process, client, &address, other).unwrap(),
        Err(UnixSocketError::File(FileError::AccessNotAllowed))
    );
    crate::fs::chmod(
        &fixture.process,
        None,
        "/server",
        USER,
        FileMode::RWXU | FileMode::WOTH,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        connect(&fixture.process, client, &address, other).unwrap(),
        Ok(())
    );
    assert!(fixture.accept(listener).unwrap().is_ok());

    let (file, _) = crate::fs::open_without_reference(
        &fixture.process,
        litebox_broker_protocol::fs::PathAnchor::None,
        "/file",
        USER,
        FileAccessMode::WriteOnly,
        FileOpenFlags::CREATE,
        FileMode::RWXU,
    )
    .unwrap()
    .unwrap();
    drop(file);
    let client = fixture.create(SocketType::Stream);
    assert_eq!(
        fixture.connect(client, &path("/file")).unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );
}

#[test]
fn path_connections_check_the_path_first() {
    let fixture = Fixture::new();
    let other = FileUser {
        user: 1000,
        group: 1000,
    };
    let client = fixture.create(SocketType::Stream);
    // As Linux, whatever holds the name: a socket of another type, or none.
    let datagram = fixture.create(SocketType::Datagram);
    assert_eq!(fixture.bind(datagram, &path("/datagram")), Ok(()));
    let closed = fixture.listener(&path("/closed"), 1);
    fixture.close(closed);
    for name in ["/datagram", "/closed"] {
        assert_eq!(
            connect(&fixture.process, client, &path(name), other).unwrap(),
            Err(UnixSocketError::File(FileError::AccessNotAllowed)),
            "{name}"
        );
    }
}

#[test]
fn path_lookups_require_the_callers_file_rights() {
    // Write rights cover creating a path name, but looking one up needs the
    // rights of a path-only open.
    let fixture = Fixture::with_rights(ObjectRights::WRITE);
    let address = path("/server");
    fixture.listener(&address, 1);
    let client = fixture.create(SocketType::Stream);
    assert_eq!(
        fixture.connect(client, &address),
        Err(BrokerError::PolicyDenied)
    );
}

#[test]
fn unconnected_streams_reject_data_operations() {
    let fixture = Fixture::new();
    let unnamed = fixture.create(SocketType::Stream);
    assert_eq!(
        listen(&fixture.process, unnamed, 1).unwrap(),
        Err(UnixSocketError::InvalidArgument)
    );
    let datagram = fixture.create(SocketType::Datagram);
    assert_eq!(
        listen(&fixture.process, datagram, 1).unwrap(),
        Err(UnixSocketError::Unsupported)
    );
    let (connected, _) = fixture.pair(SocketType::Stream);
    assert_eq!(
        listen(&fixture.process, connected, 1).unwrap(),
        Err(UnixSocketError::InvalidArgument)
    );
    assert_eq!(
        fixture.receive(unnamed, 1).unwrap(),
        Err(UnixSocketError::InvalidArgument)
    );
    assert_eq!(
        fixture.send(unnamed, b"x").unwrap(),
        Err(UnixSocketError::NotConnected)
    );
    assert_eq!(
        fixture
            .send_to(unnamed, &abstract_name(b"x"), b"x")
            .unwrap(),
        Err(UnixSocketError::Unsupported)
    );
    assert_eq!(
        fixture.readiness(unnamed),
        ReadinessFlags::WRITE | ReadinessFlags::CLOSED
    );
}

#[test]
fn full_backlogs_wait_for_accept() {
    let fixture = Fixture::new();
    let address = abstract_name(b"server");
    let listener = fixture.listener(&address, 0);
    let first = fixture.create(SocketType::Stream);
    let second = fixture.create(SocketType::Stream);
    assert_eq!(fixture.connect(first, &address).unwrap(), Ok(()));
    assert_eq!(
        fixture.connect(second, &address),
        Err(BrokerError::WouldBlock)
    );
    fixture.take_republished();

    let server = fixture.accept(listener).unwrap().unwrap();
    assert!(fixture.take_republished().contains(&second));
    assert_eq!(fixture.connect(second, &address).unwrap(), Ok(()));
    fixture.close(server);
    assert_eq!(
        fixture.send(first, b"x").unwrap(),
        Err(UnixSocketError::BrokenPipe)
    );
}

#[test]
fn closing_a_listener_resets_unaccepted_connections() {
    let fixture = Fixture::new();
    let address = abstract_name(b"server");
    let listener = fixture.listener(&address, 8);
    let client = fixture.create(SocketType::Stream);
    assert_eq!(fixture.connect(client, &address).unwrap(), Ok(()));
    assert_eq!(fixture.send(client, b"lost").unwrap(), Ok(4));
    let server = match &fixture
        .socket(client)
        .upgrade()
        .unwrap()
        .state
        .lock()
        .connection
    {
        Connection::Connected { peer, .. } => peer.clone(),
        Connection::None | Connection::Listening { .. } => panic!("the client is connected"),
    };
    fixture.close(listener);
    assert_eq!(fixture.queued(), (0, 0));
    assert!(server.upgrade().is_none());
    assert!(fixture.process.core.unix_sockets.names.read().is_empty());
    assert!(
        fixture
            .readiness(client)
            .contains(ReadinessFlags::READ | ReadinessFlags::HANGUP | ReadinessFlags::CLOSED)
    );
    assert_eq!(fixture.receive_data(client, 8), b"");
    assert_eq!(
        fixture.send(client, b"x").unwrap(),
        Err(UnixSocketError::BrokenPipe)
    );
}

#[test]
fn closed_listeners_refuse_connections_first() {
    let fixture = Fixture::new();
    let listener = fixture.listener(&abstract_name(b"listener"), 1);
    let closed = fixture.socket(listener).upgrade().unwrap();
    fixture.close(listener);
    let (client, _) = fixture.pair(SocketType::Stream);
    let client = fixture.socket(client).upgrade().unwrap();

    // A connect that found the listener before it closed is refused, even if
    // the client connected elsewhere meanwhile.
    assert_eq!(
        client.connect_to_listener(&closed, false).unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );
}

#[test]
fn sends_that_raced_a_reconnect_are_reset() {
    let fixture = Fixture::new();
    let (first, second) = fixture.pair(SocketType::Datagram);
    let (stale, _) = fixture.pair(SocketType::Datagram);
    let stale = fixture.socket(stale).upgrade().unwrap();
    let socket = fixture.socket(first).upgrade().unwrap();

    // A send that found a closed peer the socket no longer connects to is
    // reset, and the current connection stays.
    assert_eq!(
        socket.disconnect_from(Arc::as_ptr(&stale)),
        Err(UnixSocketError::ConnectionReset)
    );
    assert_eq!(fixture.send(first, b"x").unwrap(), Ok(1));
    assert_eq!(fixture.receive_data(second, 8), b"x");
}

#[test]
fn shutdown_reaches_the_connected_peer() {
    let fixture = Fixture::new();
    for socket_type in [SocketType::Stream, SocketType::SeqPacket] {
        let (first, second) = fixture.pair(socket_type);
        assert_eq!(fixture.send(first, b"tail").unwrap(), Ok(4));
        fixture.take_republished();
        shutdown(&fixture.process, first, ShutdownMode::Write)
            .unwrap()
            .unwrap();
        assert!(fixture.take_republished().contains(&second));
        assert_eq!(
            fixture.send(first, b"x").unwrap(),
            Err(UnixSocketError::BrokenPipe)
        );
        assert!(
            fixture
                .readiness(second)
                .contains(ReadinessFlags::READ | ReadinessFlags::HANGUP)
        );
        assert_eq!(fixture.receive_data(second, 8), b"tail");
        assert_eq!(fixture.receive_data(second, 8), b"");
        assert_eq!(
            receive_message(&fixture.process, second, 8, false, false, true),
            Ok(Ok(Message::default()))
        );
        assert_eq!(fixture.send(second, b"ok").unwrap(), Ok(2));
        assert_eq!(fixture.receive_data(first, 8), b"ok");

        shutdown(&fixture.process, first, ShutdownMode::Read)
            .unwrap()
            .unwrap();
        assert!(fixture.readiness(first).contains(ReadinessFlags::CLOSED));
        assert_eq!(
            fixture.send(second, b"x").unwrap(),
            Err(UnixSocketError::BrokenPipe)
        );
        assert_eq!(
            shutdown(&fixture.process, first, ShutdownMode::Abort),
            Err(BrokerError::UnsupportedOperation)
        );
    }
}

#[test]
fn closing_a_connected_socket_hangs_up_its_peer() {
    let fixture = Fixture::new();
    for socket_type in [SocketType::Stream, SocketType::SeqPacket] {
        let (first, second) = fixture.pair(socket_type);
        assert_eq!(fixture.send(second, b"unread").unwrap(), Ok(6));
        fixture.close(first);
        assert!(fixture.take_republished().contains(&second));
        assert_eq!(fixture.queued(), (0, 0));
        assert_eq!(
            fixture.readiness(second),
            ReadinessFlags::READ
                | ReadinessFlags::WRITE
                | ReadinessFlags::HANGUP
                | ReadinessFlags::CLOSED
        );
        assert_eq!(fixture.receive_data(second, 8), b"");
        assert_eq!(
            fixture.send(second, b"x").unwrap(),
            Err(UnixSocketError::BrokenPipe)
        );
    }
}

#[test]
fn full_streams_wait_for_the_reader() {
    let fixture = Fixture::new();
    let (first, second) = fixture.pair(SocketType::Stream);
    let data = vec![7; CAPACITY + 1];
    assert_eq!(fixture.send(first, &data).unwrap(), Ok(CAPACITY));
    assert_eq!(fixture.send(first, b"x"), Err(BrokerError::WouldBlock));
    assert!(!fixture.readiness(first).contains(ReadinessFlags::WRITE));
    fixture.take_republished();

    assert_eq!(fixture.receive_data(second, 1).len(), 1);
    assert!(fixture.take_republished().contains(&first));
    assert!(fixture.readiness(first).contains(ReadinessFlags::WRITE));
    assert_eq!(fixture.send(first, &data).unwrap(), Ok(1));
    assert_eq!(fixture.queued(), (CAPACITY, CAPACITY));
    assert_eq!(
        fixture.send(first, &vec![0; MAX_UNIX_SOCKET_TRANSFER_SIZE as usize + 1]),
        Err(BrokerError::ResourceExhausted)
    );
}

#[test]
fn datagrams_keep_boundaries_and_sources() {
    let fixture = Fixture::new();
    let receiver_address = abstract_name(b"receiver");
    let receiver = fixture.create(SocketType::Datagram);
    fixture.bind(receiver, &receiver_address).unwrap();
    let named = fixture.create(SocketType::Datagram);
    fixture.bind(named, &path("/named")).unwrap();
    let unnamed = fixture.create(SocketType::Datagram);

    assert_eq!(
        fixture.send_to(named, &receiver_address, b"abc").unwrap(),
        Ok(3)
    );
    assert_eq!(
        fixture.send_to(unnamed, &receiver_address, b"").unwrap(),
        Ok(0)
    );
    assert_eq!(
        fixture
            .send_to(unnamed, &receiver_address, b"defgh")
            .unwrap(),
        Ok(5)
    );

    assert_eq!(
        fixture.receive(receiver, 2).unwrap().unwrap(),
        Message {
            data: b"ab".to_vec(),
            length: 3,
            source: Some(path("/named").clone()),
        }
    );
    assert_eq!(
        fixture.receive(receiver, 8).unwrap().unwrap(),
        Message {
            source: Some(UnixSocketName::Unnamed),
            ..Message::default()
        }
    );
    let peeked = receive_message(&fixture.process, receiver, 8, true, false, false)
        .unwrap()
        .unwrap();
    assert_eq!(peeked.data, b"defgh");
    assert_eq!(peeked.source, None);
    assert_eq!(fixture.receive_data(receiver, 8), b"defgh");
    assert_eq!(fixture.receive(receiver, 8), Err(BrokerError::WouldBlock));
    assert_eq!(fixture.queued(), (0, 0));

    assert_eq!(
        fixture.send(unnamed, b"x").unwrap(),
        Err(UnixSocketError::NotConnected)
    );
    assert_eq!(
        fixture
            .send_to(unnamed, &receiver_address, &vec![0; CAPACITY + 1])
            .unwrap(),
        Err(UnixSocketError::MessageTooLarge)
    );
}

#[test]
fn connected_datagram_sockets_only_accept_their_peer() {
    let fixture = Fixture::new();
    let receiver_address = abstract_name(b"receiver");
    let receiver = fixture.create(SocketType::Datagram);
    fixture.bind(receiver, &receiver_address).unwrap();
    let peer_address = abstract_name(b"peer");
    let peer = fixture.create(SocketType::Datagram);
    fixture.bind(peer, &peer_address).unwrap();
    let other = fixture.create(SocketType::Datagram);

    assert_eq!(fixture.connect(receiver, &peer_address).unwrap(), Ok(()));
    assert_eq!(
        fixture.send_to(other, &receiver_address, b"x").unwrap(),
        Err(UnixSocketError::NotPermitted)
    );
    assert_eq!(
        fixture.connect(other, &receiver_address).unwrap(),
        Err(UnixSocketError::NotPermitted)
    );
    assert_eq!(
        fixture.send_to(peer, &receiver_address, b"x").unwrap(),
        Ok(1)
    );
    assert_eq!(fixture.send(receiver, b"y").unwrap(), Ok(1));
    assert_eq!(
        fixture.receive(peer, 1).unwrap().unwrap().source,
        Some(receiver_address.clone())
    );
    assert_eq!(
        name(&fixture.process, receiver, true).unwrap(),
        Ok(peer_address.clone())
    );

    // A closed peer is gone even while an operation still holds it, so the
    // send disconnects before checking its own shutdown.
    let held = fixture.socket(peer).upgrade().unwrap();
    fixture.close(peer);
    shutdown(&fixture.process, receiver, ShutdownMode::Write)
        .unwrap()
        .unwrap();
    assert_ne!(fixture.queued(), (0, 0));
    assert_eq!(
        fixture.send(receiver, b"z").unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );
    assert_eq!(fixture.queued(), (0, 0));
    assert_eq!(
        fixture.send(receiver, b"z").unwrap(),
        Err(UnixSocketError::NotConnected)
    );
    drop(held);
}

#[test]
fn reconnecting_a_datagram_socket_drops_queued_datagrams() {
    let fixture = Fixture::new();
    let receiver_address = abstract_name(b"receiver");
    let receiver = fixture.create(SocketType::Datagram);
    fixture.bind(receiver, &receiver_address).unwrap();
    let first_address = abstract_name(b"first");
    let first = fixture.create(SocketType::Datagram);
    fixture.bind(first, &first_address).unwrap();
    let second_address = abstract_name(b"second");
    let second = fixture.create(SocketType::Datagram);
    fixture.bind(second, &second_address).unwrap();

    assert_eq!(fixture.connect(receiver, &first_address).unwrap(), Ok(()));
    assert_eq!(
        fixture.send_to(first, &receiver_address, b"x").unwrap(),
        Ok(1)
    );
    assert_eq!(fixture.connect(receiver, &first_address).unwrap(), Ok(()));
    assert_eq!(
        fixture.queued(),
        (1 + DATAGRAM_OVERHEAD, 1 + DATAGRAM_OVERHEAD)
    );

    assert_eq!(fixture.connect(receiver, &second_address).unwrap(), Ok(()));
    assert_eq!(fixture.queued(), (0, 0));
    assert!(!fixture.readiness(receiver).contains(ReadinessFlags::READ));
    assert_eq!(
        receive_message(&fixture.process, receiver, 1, false, false, true),
        Err(BrokerError::NonBlockingWouldBlock)
    );
}

#[test]
fn full_record_receivers_wake_connected_senders() {
    let fixture = Fixture::new();
    for socket_type in [SocketType::Datagram, SocketType::SeqPacket] {
        let (first, second) = fixture.pair(socket_type);
        let record = vec![0; CAPACITY / 2];
        assert_eq!(fixture.send(first, &record).unwrap(), Ok(record.len()));
        assert_eq!(fixture.send(first, &record).unwrap(), Ok(record.len()));
        assert_eq!(fixture.send(first, b"x"), Err(BrokerError::WouldBlock));
        assert!(!fixture.readiness(first).contains(ReadinessFlags::WRITE));
        fixture.take_republished();

        assert_eq!(fixture.receive_data(second, 1).len(), 1);
        assert!(fixture.take_republished().contains(&first));
        assert!(fixture.readiness(first).contains(ReadinessFlags::WRITE));
        assert_eq!(fixture.send(first, b"x").unwrap(), Ok(1));
    }
}

#[test]
fn connecting_a_full_datagram_receiver_wakes_rejected_senders() {
    let fixture = Fixture::new();
    let receiver_address = abstract_name(b"receiver");
    let receiver = fixture.create(SocketType::Datagram);
    fixture.bind(receiver, &receiver_address).unwrap();
    let peer_address = abstract_name(b"peer");
    let peer = fixture.create(SocketType::Datagram);
    fixture.bind(peer, &peer_address).unwrap();
    let sender = fixture.create(SocketType::Datagram);
    let datagram = vec![0; CAPACITY / 2];
    for _ in 0..2 {
        assert_eq!(
            fixture
                .send_to(sender, &receiver_address, &datagram)
                .unwrap(),
            Ok(datagram.len())
        );
    }
    assert_eq!(
        fixture.send_to(sender, &receiver_address, b"x"),
        Err(BrokerError::WouldBlock)
    );
    fixture.take_republished();

    assert_eq!(fixture.connect(receiver, &peer_address).unwrap(), Ok(()));
    assert!(fixture.take_republished().contains(&sender));
    assert_eq!(
        fixture.send_to(sender, &receiver_address, b"x").unwrap(),
        Err(UnixSocketError::NotPermitted)
    );
}

#[test]
fn sequenced_packets_keep_boundaries_over_connections() {
    let fixture = Fixture::new();
    let address = abstract_name(b"server");
    let listener = fixture.typed_listener(SocketType::SeqPacket, &address, 8);
    let client = fixture.create(SocketType::SeqPacket);
    assert_eq!(fixture.connect(client, &address).unwrap(), Ok(()));
    let server = fixture.accept(listener).unwrap().unwrap();
    assert_eq!(
        fixture.socket(server).upgrade().unwrap().kind,
        SocketType::SeqPacket
    );

    assert_eq!(fixture.send(client, b"abc").unwrap(), Ok(3));
    assert_eq!(fixture.send(client, b"").unwrap(), Ok(0));
    // Like Linux, a connected sequenced-packet socket ignores the address.
    assert_eq!(
        fixture
            .send_to(client, &abstract_name(b"elsewhere"), b"defgh")
            .unwrap(),
        Ok(5)
    );
    assert_eq!(
        fixture.receive(server, 2).unwrap().unwrap(),
        Message {
            data: b"ab".to_vec(),
            length: 3,
            source: Some(UnixSocketName::Unnamed),
        }
    );
    assert_eq!(
        fixture.receive(server, 8).unwrap().unwrap(),
        Message {
            source: Some(UnixSocketName::Unnamed),
            ..Message::default()
        }
    );
    let peeked = receive_message(&fixture.process, server, 8, true, false, false)
        .unwrap()
        .unwrap();
    assert_eq!(peeked.data, b"defgh");
    assert_eq!(fixture.receive_data(server, 8), b"defgh");
    assert_eq!(fixture.receive(server, 8), Err(BrokerError::WouldBlock));

    assert_eq!(fixture.send(server, b"pong").unwrap(), Ok(4));
    let received = fixture.receive(client, 8).unwrap().unwrap();
    assert_eq!(received.data, b"pong");
    assert_eq!(received.source, Some(address.clone()));
    assert_eq!(
        fixture.send(client, &vec![0; CAPACITY + 1]).unwrap(),
        Err(UnixSocketError::MessageTooLarge)
    );
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn unconnected_sequenced_packet_sockets_reject_data_operations() {
    let fixture = Fixture::new();
    let address = abstract_name(b"server");
    let unconnected = fixture.create(SocketType::SeqPacket);
    let listener = fixture.typed_listener(SocketType::SeqPacket, &address, 1);
    for handle in [unconnected, listener] {
        assert_eq!(
            fixture.send(handle, b"x").unwrap(),
            Err(UnixSocketError::NotConnected)
        );
        assert_eq!(
            fixture.send_to(handle, &address, b"x").unwrap(),
            Err(UnixSocketError::NotConnected)
        );
        assert_eq!(
            fixture.receive(handle, 1).unwrap(),
            Err(UnixSocketError::NotConnected)
        );
    }
    assert_eq!(
        fixture.readiness(unconnected),
        ReadinessFlags::WRITE | ReadinessFlags::CLOSED
    );
}

#[test]
fn sequenced_packet_sockets_connect_only_to_their_type() {
    let fixture = Fixture::new();
    let address = abstract_name(b"server");
    fixture.listener(&address, 1);
    fixture.listener(&path("/server"), 1);
    let client = fixture.create(SocketType::SeqPacket);
    assert_eq!(
        fixture.connect(client, &address).unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );
    assert_eq!(
        fixture.connect(client, &path("/server")).unwrap(),
        Err(UnixSocketError::WrongType)
    );

    let listener = fixture.typed_listener(SocketType::SeqPacket, &address, 1);
    assert_eq!(fixture.connect(client, &address).unwrap(), Ok(()));
    assert!(fixture.accept(listener).unwrap().is_ok());
}

#[test]
fn queued_bytes_are_limited_and_refunded() {
    let fixture =
        Fixture::with_limits(BrokerCoreLimits::DEFAULT.with_unix_socket_limits(usize::MAX, 1000));
    let (first, second) = fixture.pair(SocketType::Stream);
    let mut sockets = vec![fixture.socket(first), fixture.socket(second)];
    assert_eq!(fixture.send(first, &[0; 600]).unwrap(), Ok(600));
    assert_eq!(
        fixture.send(first, &[0; 600]),
        Err(BrokerError::ResourceExhausted)
    );
    assert_eq!(fixture.queued(), (600, 600));
    assert_eq!(fixture.receive_data(second, 100).len(), 100);
    assert_eq!(fixture.queued(), (500, 500));
    fixture.close(second);
    assert_eq!(fixture.queued(), (0, 0));
    fixture.close(first);

    let (first, second) = fixture.pair(SocketType::Datagram);
    sockets.extend([fixture.socket(first), fixture.socket(second)]);
    assert_eq!(fixture.send(first, &[0; 600]).unwrap(), Ok(600));
    assert_eq!(
        fixture.queued(),
        (600 + DATAGRAM_OVERHEAD, 600 + DATAGRAM_OVERHEAD)
    );
    assert_eq!(
        fixture.send(first, &[0; 200]),
        Err(BrokerError::ResourceExhausted)
    );
    fixture.close(first);
    fixture.close(second);
    assert_eq!(fixture.queued(), (0, 0));
    assert!(sockets.iter().all(|socket| socket.upgrade().is_none()));
}

#[test]
fn unaccepted_connections_are_charged_to_the_listener() {
    let fixture = Fixture::with_limits(
        BrokerCoreLimits::DEFAULT.with_unix_socket_limits(usize::MAX, CONNECTION_OVERHEAD),
    );
    let address = abstract_name(b"server");
    let listener = fixture.listener(&address, 8);
    let first = fixture.create(SocketType::Stream);
    assert_eq!(fixture.connect(first, &address).unwrap(), Ok(()));
    assert_eq!(fixture.queued(), (CONNECTION_OVERHEAD, CONNECTION_OVERHEAD));
    let second = fixture.create(SocketType::Stream);
    assert_eq!(
        fixture.connect(second, &address),
        Err(BrokerError::ResourceExhausted)
    );

    let accepted = fixture.accept(listener).unwrap().unwrap();
    assert_eq!(fixture.queued(), (0, 0));
    assert_eq!(fixture.connect(second, &address).unwrap(), Ok(()));
    fixture.close(listener);
    assert_eq!(fixture.queued(), (0, 0));
    fixture.close(accepted);
}

#[test]
fn duplicated_references_share_one_socket() {
    let fixture = Fixture::new();
    let child = fixture
        .process
        .create_test_child(fixture.process.pid_namespace(), false)
        .unwrap();
    let (first, second) = fixture.pair(SocketType::Stream);
    let duplicated = fixture
        .process
        .duplicate_object_reference_to(
            handle_of(&fixture.process, first),
            &child,
            ObjectRights::all(),
        )
        .unwrap();
    let [duplicated] = install(
        &child,
        [(duplicated, FdKind::Unix(SocketType::Stream))],
        &fixture.readiness_sink,
    );
    fixture.close(first);
    assert_eq!(fixture.send(second, b"child").unwrap(), Ok(5));
    assert_eq!(
        receive_message(&child, duplicated, 8, false, false, false)
            .unwrap()
            .unwrap()
            .data,
        b"child"
    );
    child.initial_task().unwrap().close_fd(duplicated).unwrap();
    assert_eq!(fixture.receive_data(second, 8), b"");
}

#[test]
fn a_duplicate_keeps_queued_data_if_the_source_closes_during_transfer() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    Fixture::send_objects(process, sender, b"self", &[reader]).unwrap();
    let source = process
        .object_reference(handle_of(process, reader))
        .unwrap();
    fixture.close(reader);
    let duplicate = fixture.other.duplicate_open_reference(source).unwrap();
    let [fd] = install(
        &fixture.other,
        [(duplicate, FdKind::Unix(SocketType::Datagram))],
        &fixture.readiness_sink,
    );
    let (data, received) = fixture.receive_objects(&fixture.other, fd, 8, 1, false);
    assert_eq!(data, b"self");
    assert_eq!(received.objects.len(), 1);
}

#[test]
fn sockets_connect_to_themselves_only_as_datagram_sockets() {
    let fixture = Fixture::new();
    let listening_address = abstract_name(b"listening");
    let listener = fixture.listener(&listening_address, 8);
    assert_eq!(
        fixture.connect(listener, &listening_address).unwrap(),
        Err(UnixSocketError::InvalidArgument)
    );
    let bound_address = abstract_name(b"bound");
    let bound = fixture.create(SocketType::Stream);
    fixture.bind(bound, &bound_address).unwrap();
    assert_eq!(
        fixture.connect(bound, &bound_address).unwrap(),
        Err(UnixSocketError::ConnectionRefused)
    );

    let address = abstract_name(b"datagram");
    let datagram = fixture.create(SocketType::Datagram);
    fixture.bind(datagram, &address).unwrap();
    assert_eq!(fixture.connect(datagram, &address).unwrap(), Ok(()));
    assert_eq!(fixture.send(datagram, b"self").unwrap(), Ok(4));
    let received = fixture.receive(datagram, 8).unwrap().unwrap();
    assert_eq!(received.data, b"self");
    assert_eq!(received.source, Some(address.clone()));
}

#[test]
fn stream_directions_transfer_in_parallel() {
    const LENGTH: usize = 4 * CAPACITY;
    const CHUNK: u32 = 4096;
    let fixture = Fixture::new();
    let (first, second) = fixture.pair(SocketType::Stream);
    let data: Vec<u8> = (0..LENGTH)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    std::thread::scope(|scope| {
        for (sender, receiver) in [(first, second), (second, first)] {
            let (fixture, data) = (&fixture, &data);
            scope.spawn(move || {
                let mut sent = 0;
                while sent < LENGTH {
                    let end = LENGTH.min(sent + CHUNK as usize);
                    sent += Fixture::retry(|| fixture.send(sender, &data[sent..end])).unwrap();
                }
            });
            scope.spawn(move || {
                let mut received = Vec::new();
                while received.len() < LENGTH {
                    let chunk = Fixture::retry(|| fixture.receive(receiver, CHUNK));
                    received.extend(chunk.unwrap().data);
                }
                assert_eq!(received, *data);
            });
        }
    });
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn datagram_senders_share_a_receiver_in_parallel() {
    const SENDERS: usize = 4;
    const DATAGRAMS: u16 = 500;
    let fixture = Fixture::new();
    let address = abstract_name(b"receiver");
    let receiver = fixture.create(SocketType::Datagram);
    fixture.bind(receiver, &address).unwrap();
    let senders: Vec<_> = (0..SENDERS)
        .map(|_| fixture.create(SocketType::Datagram))
        .collect();
    std::thread::scope(|scope| {
        for (index, &sender) in senders.iter().enumerate() {
            let (fixture, address) = (&fixture, &address);
            scope.spawn(move || {
                for sequence in 0..DATAGRAMS {
                    let [high, low] = sequence.to_be_bytes();
                    let datagram = [u8::try_from(index).unwrap(), high, low];
                    let sent = Fixture::retry(|| fixture.send_to(sender, address, &datagram));
                    assert_eq!(sent, Ok(3));
                }
            });
        }
        let mut next = [0; SENDERS];
        for _ in 0..SENDERS * usize::from(DATAGRAMS) {
            let datagram = Fixture::retry(|| fixture.receive(receiver, 8)).unwrap();
            let [index, high, low] = datagram.data[..] else {
                panic!("datagrams keep their boundaries");
            };
            let sequence = &mut next[usize::from(index)];
            assert_eq!(u16::from_be_bytes([high, low]), *sequence);
            *sequence += 1;
        }
    });
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn closing_a_peer_races_with_sending() {
    let fixture = Fixture::new();
    for (socket_type, refused) in [
        (SocketType::Stream, UnixSocketError::BrokenPipe),
        (SocketType::Datagram, UnixSocketError::ConnectionRefused),
    ] {
        for _ in 0..50 {
            let (first, second) = fixture.pair(socket_type);
            let sockets = [fixture.socket(first), fixture.socket(second)];
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    loop {
                        match fixture.send(first, &[0; 1024]) {
                            Ok(Ok(_)) | Err(BrokerError::WouldBlock) => {}
                            Ok(Err(error)) if error == refused => break,
                            other => panic!("unexpected send result {other:?}"),
                        }
                    }
                });
                scope.spawn(|| fixture.close(second));
            });
            fixture.close(first);
            assert_eq!(fixture.queued(), (0, 0));
            assert!(sockets.iter().all(|socket| socket.upgrade().is_none()));
        }
    }
}

#[test]
fn opposite_connects_do_not_deadlock() {
    let fixture = Fixture::new();
    for round in 0..100_u32 {
        let listening_address = abstract_name(&round.to_be_bytes());
        let bound_address = abstract_name(&(!round).to_be_bytes());
        let listener = fixture.listener(&listening_address, 8);
        let bound = fixture.create(SocketType::Stream);
        fixture.bind(bound, &bound_address).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert_eq!(fixture.connect(bound, &listening_address).unwrap(), Ok(()));
            });
            scope.spawn(|| {
                assert_eq!(
                    fixture.connect(listener, &bound_address).unwrap(),
                    Err(UnixSocketError::InvalidArgument)
                );
            });
        });
        fixture.close(listener);
        fixture.close(bound);
    }
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn messages_carry_references_to_other_processes() {
    let fixture = Fixture::new();
    let address = abstract_name(b"carrier");
    let listener = fixture.listener(&address, 1);
    let client = create(
        &fixture.other,
        SocketType::Stream,
        FileOpenFlags::NONE,
        &fixture.readiness_sink,
    )
    .unwrap();
    connect(&fixture.other, client, &address, USER)
        .unwrap()
        .unwrap();
    let server = fixture.accept(listener).unwrap().unwrap();

    let (carried, kept) = fixture.pair(SocketType::SeqPacket);
    assert_eq!(
        Fixture::send_objects(&fixture.process, server, b"hi", &[carried]),
        Ok(2)
    );
    // The carried reference keeps the socket open.
    fixture.close(carried);
    let (data, received) = fixture.receive_objects(&fixture.other, client, 8, 4, false);
    assert_eq!(data, b"hi");
    assert!(!received.objects_truncated);
    let [object] = received.objects[..] else {
        panic!("expected one object, got {:?}", received.objects);
    };
    assert_eq!(
        fixture.other.fd_kind(object),
        Ok(FdKind::Unix(SocketType::SeqPacket))
    );
    assert_eq!(
        Fixture::send_objects(&fixture.other, object, b"ping", &[]),
        Ok(4)
    );
    assert_eq!(fixture.receive_data(kept, 8), b"ping");
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn stream_receives_stop_after_the_bytes_sent_with_objects() {
    let fixture = Fixture::new();
    let (sender, reader) = fixture.pair(SocketType::Stream);
    let (carried, _kept) = fixture.pair(SocketType::Datagram);
    let process = &fixture.process;
    assert_eq!(Fixture::send_objects(process, sender, b"ab", &[]), Ok(2));
    assert_eq!(
        Fixture::send_objects(process, sender, b"cd", &[carried]),
        Ok(2)
    );
    assert_eq!(
        Fixture::send_objects(process, sender, b"ef", &[carried]),
        Ok(2)
    );

    // Peeking duplicates the objects and leaves them queued.
    let (data, peeked) = fixture.receive_objects(process, reader, 16, 4, true);
    assert_eq!(data, b"abcd");
    assert_eq!(peeked.objects.len(), 1);
    fixture.close(peeked.objects[0]);
    // A receive that ends before the carried bytes gets no objects.
    let (data, received) = fixture.receive_objects(process, reader, 1, 4, false);
    assert_eq!((&data[..], received.objects.len()), (&b"a"[..], 0));
    // A receive that starts in plain bytes stops after the carried ones.
    let (data, received) = fixture.receive_objects(process, reader, 16, 4, false);
    assert_eq!((&data[..], received.objects.len()), (&b"bcd"[..], 1));
    fixture.close(received.objects[0]);
    // A partial receive of carried bytes still gets their objects, once.
    let (data, received) = fixture.receive_objects(process, reader, 1, 4, false);
    assert_eq!((&data[..], received.objects.len()), (&b"e"[..], 1));
    fixture.close(received.objects[0]);
    let (data, received) = fixture.receive_objects(process, reader, 16, 4, false);
    assert_eq!((&data[..], received.objects.len()), (&b"f"[..], 0));
    fixture.close(carried);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn receives_discard_the_objects_beyond_their_limit() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (first, first_peer) = fixture.pair(SocketType::Stream);
    let (second, second_peer) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, sender, b"", &[first, second]),
        Ok(0)
    );
    fixture.close(first);
    fixture.close(second);

    let (data, received) = fixture.receive_objects(process, reader, 16, 1, false);
    assert_eq!(data, b"");
    assert!(received.objects_truncated);
    assert_eq!(received.objects.len(), 1);
    // The discarded socket closed, so its peer hung up.
    assert!(fixture.hung_up(second_peer));
    assert!(!fixture.hung_up(first_peer));
    fixture.close(received.objects[0]);
    assert!(fixture.hung_up(first_peer));
    assert_eq!(fixture.queued(), (0, 0));
}
#[test]
fn streams_carry_no_objects_without_data() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Stream);
    let (carried, peer) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, sender, b"", &[carried]),
        Ok(0)
    );
    fixture.close(carried);
    assert!(fixture.hung_up(peer));
    assert_eq!(fixture.receive(reader, 8), Err(BrokerError::WouldBlock));
}

#[test]
fn the_collector_reclaims_sockets_only_messages_reach() {
    let fixture = Fixture::new();
    let process = &fixture.process;

    // A socket sent over itself.
    let (sender, reader) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[reader]),
        Ok(1)
    );
    fixture.close(reader);
    assert_eq!(fixture.references(), 0);
    // Its peer closed, so the sender hung up.
    assert!(fixture.hung_up(sender));
    fixture.close(sender);

    // Two sockets carried by each other's messages.
    let (first_sender, first_receiver) = fixture.pair(SocketType::Datagram);
    let (second_sender, second_receiver) = fixture.pair(SocketType::Datagram);
    let socket = fixture.socket(first_receiver);
    Fixture::send_objects(process, first_sender, b"1", &[second_receiver]).unwrap();
    Fixture::send_objects(process, second_sender, b"2", &[first_receiver]).unwrap();
    fixture.close(first_receiver);
    assert_eq!(fixture.references(), 2);
    fixture.close(second_receiver);
    assert_eq!(fixture.references(), 0);
    assert!(socket.upgrade().is_none());
    fixture.close(first_sender);
    fixture.close(second_sender);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn the_collector_keeps_sockets_that_live_sockets_messages_reach() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::SeqPacket);
    let (outer, outer_peer) = fixture.pair(SocketType::SeqPacket);
    let (inner, inner_peer) = fixture.pair(SocketType::SeqPacket);
    // `inner` is reached only through `outer`'s queue, which `reader`'s
    // queue reaches.
    fixture.send(inner_peer, b"payload").unwrap().unwrap();
    Fixture::send_objects(process, sender, b"o", &[outer]).unwrap();
    Fixture::send_objects(process, outer_peer, b"i", &[inner]).unwrap();
    fixture.close(inner);
    fixture.close(outer);
    assert_eq!(fixture.references(), 2);

    let (_, received) = fixture.receive_objects(process, reader, 8, 1, false);
    let outer = received.objects[0];
    let (data, received) = fixture.receive_objects(process, outer, 8, 1, false);
    assert_eq!(data, b"i");
    let inner = received.objects[0];
    assert_eq!(fixture.receive_data(inner, 8), b"payload");
    assert_eq!(Fixture::send_objects(process, inner, b"!", &[]), Ok(1));
    assert_eq!(fixture.receive_data(inner_peer, 8), b"!");
    for fd in [sender, reader, outer, outer_peer, inner, inner_peer] {
        fixture.close(fd);
    }
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn closing_deeply_nested_sockets_takes_bounded_stack() {
    const DEPTH: usize = 1000;
    let fixture = Fixture::new();
    let process = &fixture.process;
    // Each socket carries the next, and is carried before it carries
    // anything, so the chain grows from the top.
    let (mut sender, top) = fixture.pair(SocketType::Datagram);
    for _ in 0..DEPTH {
        let (next_sender, next) = fixture.pair(SocketType::Datagram);
        assert_eq!(Fixture::send_objects(process, sender, b"", &[next]), Ok(0));
        fixture.close(sender);
        fixture.close(next);
        sender = next_sender;
    }
    fixture.close(sender);
    assert_eq!(fixture.references(), DEPTH);
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn_scoped(scope, || fixture.close(top))
            .unwrap()
            .join()
            .unwrap();
    });
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}
#[test]
fn failed_sends_release_their_objects() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (carried, peer) = fixture.pair(SocketType::Stream);
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    shutdown(process, reader, ShutdownMode::Read)
        .unwrap()
        .unwrap();
    assert_eq!(
        Fixture::send_objects(process, sender, b"", &[carried]),
        Err(UnixSocketError::BrokenPipe)
    );
    assert_eq!(fixture.references(), 0);
    fixture.close(carried);
    assert!(fixture.hung_up(peer));
}

#[test]
fn failed_record_sends_collect_cycles_after_the_last_close() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let task = process.initial_task().unwrap();
    for kind in [SocketType::Datagram, SocketType::SeqPacket] {
        let (sender, reader) = fixture.pair(kind);
        shutdown(process, reader, ShutdownMode::Read)
            .unwrap()
            .unwrap();
        let (peer, carried) = fixture.pair(SocketType::Stream);
        Fixture::send_objects(process, peer, b"self", &[carried]).unwrap();
        let mut carrying = Carrying::new(&task, &[carried]).unwrap().unwrap();
        fixture.close(carried);
        assert!(!fixture.hung_up(peer));
        let file = open_file(process, sender).unwrap();
        let lease = Lease::new(&file, ObjectRights::WRITE).unwrap();
        let data: &[u8] = b"x";
        assert_eq!(
            super::send(&task, &lease, None, &mut carrying, &data, USER, false).unwrap(),
            Err(UnixSocketError::BrokenPipe)
        );
        drop(carrying);
        assert!(fixture.hung_up(peer));
    }
}

#[test]
fn sends_carry_only_objects_the_sender_owns() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, _reader) = fixture.pair(SocketType::Datagram);
    let (carried, _) = fixture.pair(SocketType::Datagram);
    let other = &fixture.other;
    let (_, write) = crate::pipe::create(other, 16, 1, FileOpenFlags::NONE).unwrap();
    let [write] = install(other, [(write, FdKind::PipeWrite)], &fixture.readiness_sink);
    let foreign = GuestFd(42);
    other
        .initial_task()
        .unwrap()
        .duplicate_fd(
            write,
            litebox_broker_protocol::fd::DupTarget::Exact {
                number: foreign,
                distinct: true,
            },
            false,
        )
        .unwrap();
    assert_eq!(
        send(process, sender, None, &[carried, foreign], b"x"),
        Err(BrokerError::UnknownObject)
    );
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn received_references_publish_changes_the_sender_makes() {
    let fixture = Fixture::new();
    let other = &fixture.other;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let reader = fixture
        .process
        .duplicate_object_reference_to(
            handle_of(&fixture.process, reader),
            other,
            ObjectRights::WAIT,
        )
        .unwrap();
    let [reader] = install(
        other,
        [(reader, FdKind::Unix(SocketType::Datagram))],
        &fixture.readiness_sink,
    );
    let (write_end, read_end) = fixture.pipe();
    assert_eq!(
        Fixture::send_objects(&fixture.process, sender, b"x", &[read_end]),
        Ok(1)
    );
    let sink = Arc::new(TestReadinessSink::default());
    let readiness_sink: Arc<dyn ReadinessSink> = sink.clone();
    let mut data = vec![0; 8];
    let options = ReceiveOptions {
        nonblocking: true,
        max_fds: 1,
        ..ReceiveOptions::default()
    };
    let received = receive_objects(other, reader, &mut data, options, &readiness_sink);
    let received_read_end = handle_of(other, received.objects[0]);
    sink.published.lock().unwrap().clear();
    sink.republished.lock().unwrap().clear();

    let mut byte = *b"w";
    assert_eq!(
        write_fd(
            &fixture.process.initial_task().unwrap(),
            write_end,
            &mut byte
        ),
        Ok(FdResponse::Io(1))
    );
    let publications: Vec<_> = sink
        .published
        .lock()
        .unwrap()
        .iter()
        .chain(sink.republished.lock().unwrap().iter())
        .copied()
        .collect();
    assert!(
        publications.contains(&(received_read_end, ReadinessFlags::READ)),
        "the receiver's read end published no readiness: {publications:?}"
    );
}

#[test]
fn passed_references_keep_the_senders_rights() {
    let fixture = Fixture::new();
    let other = &fixture.other;
    let (sender, reader) = create_pair(
        other,
        SocketType::Datagram,
        FileOpenFlags::NONE,
        &fixture.readiness_sink,
    )
    .unwrap();
    let (carried, _) = fixture.pair(SocketType::Datagram);
    let reduced = fixture
        .process
        .duplicate_object_reference_to(
            handle_of(&fixture.process, carried),
            other,
            ObjectRights::WAIT,
        )
        .unwrap();
    let [reduced] = install(
        other,
        [(reduced, FdKind::Unix(SocketType::Datagram))],
        &fixture.readiness_sink,
    );
    assert_eq!(
        Fixture::send_objects(other, sender, b"x", &[reduced]),
        Ok(1)
    );
    let (_, received) = fixture.receive_objects(other, reader, 8, 1, false);
    let (_, rights) = other
        .initial_task()
        .unwrap()
        .fd_object(received.objects[0])
        .unwrap();
    assert_eq!(rights, ObjectRights::WAIT);
}

#[test]
fn closing_a_socket_releases_the_objects_queued_for_it() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Stream);
    let (carried, carried_peer) = fixture.pair(SocketType::Stream);
    // Releasing the sender, which the reader's queue carries, hangs up the
    // reader while it closes.
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[carried, sender]),
        Ok(1)
    );
    fixture.close(carried);
    fixture.close(sender);
    assert_eq!(fixture.references(), 2);
    assert!(!fixture.hung_up(carried_peer));
    fixture.close(reader);
    assert!(fixture.hung_up(carried_peer));
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}
#[test]
fn reconnecting_a_datagram_socket_releases_the_objects_queued_for_it() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (carried, carried_peer) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[carried]),
        Ok(1)
    );
    fixture.close(carried);
    let target = fixture.create(SocketType::Datagram);
    let address = abstract_name(b"target");
    fixture.bind(target, &address).unwrap();
    assert_eq!(fixture.connect(reader, &address).unwrap(), Ok(()));
    assert!(fixture.hung_up(carried_peer));
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn receivers_out_of_references_get_the_objects_that_fit() {
    let fixture = Fixture::with_limits(BrokerCoreLimits {
        max_references: 6,
        ..BrokerCoreLimits::DEFAULT
    });
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (first, first_peer) = fixture.pair(SocketType::Stream);
    let (second, second_peer) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[first, second]),
        Ok(1)
    );
    fixture.close(first);
    fixture.close(second);
    // Leaves room for one more reference.
    fixture.create(SocketType::Datagram);
    let (data, received) = fixture.receive_objects(process, reader, 8, 2, false);
    assert_eq!(data, b"x");
    assert_eq!(received.objects.len(), 1);
    assert!(received.objects_truncated);
    assert!(!fixture.hung_up(first_peer));
    assert!(fixture.hung_up(second_peer));
    assert_eq!(fixture.references(), 0);
}

#[test]
fn peeking_a_datagram_leaves_its_objects_queued() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (carried, carried_peer) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[carried]),
        Ok(1)
    );
    fixture.close(carried);
    let (_, peeked) = fixture.receive_objects(process, reader, 8, 1, true);
    assert_eq!(fixture.references(), 1);
    let (_, received) = fixture.receive_objects(process, reader, 8, 1, false);
    assert_eq!((peeked.objects.len(), received.objects.len()), (1, 1));
    assert_eq!(fixture.references(), 0);
    fixture.close(peeked.objects[0]);
    assert!(!fixture.hung_up(carried_peer));
    fixture.close(received.objects[0]);
    assert!(fixture.hung_up(carried_peer));
}

#[test]
fn the_collector_reclaims_listeners_their_backlogs_carry() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let address = abstract_name(b"listener");
    let listener = fixture.listener(&address, 1);
    let client = fixture.create(SocketType::Stream);
    assert_eq!(fixture.connect(client, &address).unwrap(), Ok(()));
    // The connection waiting in the listener's backlog queues the listener.
    assert_eq!(
        Fixture::send_objects(process, client, b"x", &[listener]),
        Ok(1)
    );
    fixture.close(listener);
    assert_eq!(fixture.references(), 0);
    assert!(fixture.hung_up(client));
    fixture.close(client);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn closing_a_listener_releases_the_objects_queued_for_its_backlog() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let address = abstract_name(b"listener");
    let listener = fixture.listener(&address, 1);
    let client = fixture.create(SocketType::Stream);
    assert_eq!(fixture.connect(client, &address).unwrap(), Ok(()));
    let (carried, carried_peer) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, client, b"x", &[carried]),
        Ok(1)
    );
    fixture.close(carried);
    fixture.close(listener);
    assert!(fixture.hung_up(carried_peer));
    assert_eq!(fixture.references(), 0);
    fixture.close(client);
    assert_eq!(fixture.queued(), (0, 0));
}

/// Sends `reader`, a datagram socket connected to `sender`, over itself and
/// over the datagram socket `channel`, then closes it.
fn queue_cycle_reached_from(fixture: &Fixture, sender: GuestFd, reader: GuestFd, channel: GuestFd) {
    let process = &fixture.process;
    assert_eq!(
        Fixture::send_objects(process, sender, b"self", &[reader]),
        Ok(4)
    );
    assert_eq!(
        Fixture::send_objects(process, channel, b"held", &[reader]),
        Ok(4)
    );
    fixture.close(reader);
}

#[test]
fn the_collector_keeps_cycles_other_sockets_reach() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (channel, channel_reader) = fixture.pair(SocketType::Datagram);
    queue_cycle_reached_from(&fixture, sender, reader, channel);
    assert_eq!(fixture.references(), 2);
    let (data, received) = fixture.receive_objects(process, channel_reader, 8, 1, false);
    assert_eq!(data, b"held");
    let [reader] = received.objects[..] else {
        panic!("expected one object, got {:?}", received.objects);
    };
    let (data, received) = fixture.receive_objects(process, reader, 8, 1, false);
    assert_eq!(data, b"self");
    assert_eq!(received.objects.len(), 1);
    assert_eq!(fixture.references(), 0);
}

#[test]
fn a_peek_keeps_the_socket_live_until_installation() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (channel, channel_reader) = fixture.pair(SocketType::Datagram);
    queue_cycle_reached_from(&fixture, sender, reader, channel);
    let file = open_file(process, channel_reader).unwrap();
    let lease = Lease::new(&file, ObjectRights::WAIT).unwrap();
    let options = ReceiveOptions {
        peek: true,
        max_fds: 1,
        ..Default::default()
    };
    let (_, peeked) = super::receive(&lease, &mut [0; 8], options)
        .unwrap()
        .unwrap();
    let (_, consumed) = fixture.receive_objects(process, channel_reader, 8, 0, false);
    assert!(consumed.objects_truncated);
    let (installed, truncated) = peeked.install(
        &process.initial_task().unwrap(),
        options,
        ObjectRights::all(),
        &fixture.readiness_sink,
    );
    assert!(!truncated);
    assert_eq!(fixture.receive_data(installed[0].fd, 8), b"self");
}

#[test]
fn peeks_deliver_sockets_only_once_a_collection_ends() {
    let fixture = Arc::new(Fixture::new());
    let process = &fixture.process;
    let (channel, channel_reader) = fixture.pair(SocketType::Datagram);
    let (peer, carried) = fixture.pair(SocketType::Datagram);
    fixture.send(peer, b"data").unwrap().unwrap();
    // The carrier is in flight too, so its own reference to the socket does
    // not keep it once the process closes the carrier.
    Fixture::send_objects(process, channel, b"x", &[carried, channel_reader]).unwrap();
    let socket = fixture.socket(carried).upgrade().unwrap();
    fixture.close(carried);
    // A collection holds this lock throughout. One that already found the
    // socket unheld would purge it if the process could close the carrier
    // before the collection examined that.
    let collection = process.core.unix_sockets.in_flight.lock();
    let (done, finished) = std::sync::mpsc::channel();
    let peeking = Arc::clone(&fixture);
    std::thread::spawn(move || {
        let (_, peeked) = peeking.receive_objects(&peeking.process, channel_reader, 1, 1, true);
        done.send(peeked.objects[0]).unwrap();
    });
    wait_until(|| socket.holders.load(Ordering::SeqCst) != 0);
    let early = finished.recv_timeout(GRACE);
    drop(collection);
    assert!(
        early.is_err(),
        "a peek delivered a socket during a collection"
    );
    let peeked = finished.recv_timeout(TIMEOUT).unwrap();
    fixture.close(channel_reader);
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.receive_data(peeked, 8), b"data");
}

#[test]
fn receives_that_discard_objects_collect_the_garbage_left() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (channel, channel_reader) = fixture.pair(SocketType::Datagram);
    queue_cycle_reached_from(&fixture, sender, reader, channel);
    let (_, received) = fixture.receive_objects(process, channel_reader, 8, 0, false);
    assert!(received.objects_truncated);
    assert_eq!(fixture.references(), 0);
}

#[test]
fn failed_installation_releases_the_last_reference_to_a_cycle() {
    let fixture = Fixture::with_limits(BrokerCoreLimits {
        max_references: 4,
        ..BrokerCoreLimits::DEFAULT
    });
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (channel, channel_reader) = fixture.pair(SocketType::Datagram);
    queue_cycle_reached_from(&fixture, sender, reader, channel);
    // Fill the slot freed by closing `reader` so the receiver cannot install it.
    fixture.create(SocketType::Datagram);
    let (data, received) = fixture.receive_objects(&fixture.process, channel_reader, 8, 1, false);
    assert_eq!(data, b"held");
    assert_eq!(received.objects, []);
    assert!(received.objects_truncated);
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn closing_a_just_received_socket_collects_its_cycle() {
    let fixture = Fixture::new();
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (channel, channel_reader) = fixture.pair(SocketType::Datagram);
    queue_cycle_reached_from(&fixture, sender, reader, channel);
    let (_, received) = fixture.receive_objects(&fixture.process, channel_reader, 8, 1, false);
    fixture.close(received.objects[0]);
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn sends_out_of_references_collect_garbage_first() {
    let fixture =
        Fixture::with_limits(BrokerCoreLimits::DEFAULT.with_process_quotas(8, usize::MAX));
    let process = &fixture.process;
    // A socket sent over itself, whose garbage a release check that never
    // ran leaves uncollected.
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[reader]),
        Ok(1)
    );
    let socket = fixture.socket(reader).upgrade().unwrap();
    socket.holders.fetch_add(1, Ordering::SeqCst);
    fixture.close(reader);
    socket.holders.fetch_sub(1, Ordering::SeqCst);
    drop(socket);
    let (_, read_end) = fixture.pipe();
    let (channel, _channel_reader) = fixture.pair(SocketType::Datagram);
    assert_eq!(
        Fixture::send_objects(process, channel, b"x", &[read_end; 8]),
        Ok(1)
    );
}

#[test]
fn temporary_references_do_not_keep_garbage() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    // A socket sent over itself, closed while a lookup holds its object.
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[reader]),
        Ok(1)
    );
    let (temporary, _) = process.initial_task().unwrap().fd_object(reader).unwrap();
    fixture.close(reader);
    assert_eq!(fixture.references(), 0);
    drop(temporary);
    fixture.close(sender);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn closing_a_socket_collects_the_garbage_its_messages_reached() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    // A socket sent over itself, whose last outside reference is queued for
    // a socket that an open file outlives the descriptor of.
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (holder_sender, holder) = fixture.pair(SocketType::Datagram);
    assert_eq!(
        Fixture::send_objects(process, sender, b"self", &[reader]),
        Ok(4)
    );
    assert_eq!(
        Fixture::send_objects(process, holder_sender, b"held", &[reader]),
        Ok(4)
    );
    fixture.close(reader);
    let file = open_file(process, holder).unwrap();
    fixture.close(holder);
    assert_eq!(fixture.references(), 2);
    drop(file);
    assert_eq!(fixture.references(), 0);
    fixture.close(sender);
    fixture.close(holder_sender);
    assert_eq!(fixture.queued(), (0, 0));
}

/// A sink that holds its next delivery once armed until released, and
/// records the last readiness delivered to it.
#[derive(Default)]
struct HoldNextDelivery {
    held: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    delivered: Mutex<Option<ReadinessFlags>>,
}

impl HoldNextDelivery {
    /// Watches `fd` with a new sink.
    fn watch(process: &BrokerProcess, fd: GuestFd) -> Arc<Self> {
        let hold = Arc::new(Self::default());
        let sink: Arc<dyn ReadinessSink> = hold.clone();
        process.watch_fd(handle_of(process, fd), &sink).unwrap();
        hold
    }

    /// Arms the sink, returning a channel that reports the held delivery and
    /// one that releases it.
    fn arm(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        *self.held.lock() = Some((entered_tx, release_rx));
        (entered, release)
    }
}

impl ReadinessSink for HoldNextDelivery {
    fn max_tracked_objects(&self) -> usize {
        1
    }

    fn publish(&self, _: ObjectHandle, ready: ReadinessFlags) -> Result<()> {
        let held = self.held.lock().take();
        if let Some((entered, release)) = held {
            entered.send(()).unwrap();
            release.recv_timeout(TIMEOUT).unwrap();
        }
        *self.delivered.lock() = Some(ready);
        Ok(())
    }

    fn republish(&self, handle: ObjectHandle, ready: ReadinessFlags) -> Result<()> {
        self.publish(handle, ready)
    }

    fn retire(&self, _: ObjectHandle) {}
}

#[test]
fn collection_rechecks_cycles_released_while_it_discards_a_queue() {
    let fixture = Arc::new(Fixture::new());
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (peer, carried) = fixture.pair(SocketType::Stream);
    Fixture::send_objects(process, peer, b"self", &[carried]).unwrap();
    Fixture::send_objects(process, sender, &vec![0; CAPACITY], &[reader, carried]).unwrap();
    assert!(!fixture.readiness(sender).contains(ReadinessFlags::WRITE));
    let hold = HoldNextDelivery::watch(process, sender);
    let (entered, release) = hold.arm();
    // Closing the receiver purges its queue, then wakes the sender before it
    // releases what the queue carried.
    let (done, finished) = std::sync::mpsc::channel();
    let closer = Arc::clone(&fixture);
    std::thread::spawn(move || {
        closer.close(reader);
        done.send(()).unwrap();
    });
    entered.recv_timeout(TIMEOUT).unwrap();
    fixture.close(carried);
    assert!(!fixture.hung_up(peer));
    release.send(()).unwrap();
    finished.recv_timeout(TIMEOUT).unwrap();
    assert!(fixture.hung_up(peer));
    assert_eq!(fixture.references(), 0);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn sends_that_raced_a_close_collect_the_cycle_they_complete() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    // Sending the receiver over itself while its last descriptor closes.
    let task = process.initial_task().unwrap();
    let mut carrying = Carrying::new(&task, &[reader]).unwrap().unwrap();
    fixture.close(reader);
    assert_eq!(fixture.references(), 1);
    let file = open_file(process, sender).unwrap();
    let lease = Lease::new(&file, ObjectRights::WRITE).unwrap();
    let data: &[u8] = b"x";
    assert_eq!(
        super::send(&task, &lease, None, &mut carrying, &data, USER, false).unwrap(),
        Ok(1)
    );
    drop(carrying);
    assert_eq!(fixture.references(), 0);
    drop((lease, file));
    fixture.close(sender);
    assert_eq!(fixture.queued(), (0, 0));
}

#[test]
fn releasing_a_process_collects_the_garbage_it_leaves() {
    let Fixture {
        process,
        other,
        readiness_sink,
        ..
    } = Fixture::new();
    let (sender, reader) = create_pair(
        &other,
        SocketType::Datagram,
        FileOpenFlags::NONE,
        &readiness_sink,
    )
    .unwrap();
    assert_eq!(send(&other, sender, None, &[reader], b"x").unwrap(), Ok(1));
    let references = || process.core.unix_sockets.references.load(Ordering::Relaxed);
    assert_eq!(references(), 1);
    drop(other);
    assert_eq!(references(), 0);
}

#[test]
fn closes_that_raced_an_operation_collect_once_it_ends() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    // A socket sent over itself, closed while an operation holds it open.
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[reader]),
        Ok(1)
    );
    let file = open_file(process, reader).unwrap();
    let lease = Lease::new(&file, ObjectRights::WAIT).unwrap();
    fixture.close(reader);
    assert_eq!(fixture.references(), 1);
    drop(lease);
    drop(file);
    assert_eq!(fixture.references(), 0);
    fixture.close(sender);
    assert_eq!(fixture.queued(), (0, 0));
}
#[test]
fn references_in_flight_are_limited_per_sender() {
    let fixture =
        Fixture::with_limits(BrokerCoreLimits::DEFAULT.with_process_quotas(8, usize::MAX));
    let process = &fixture.process;
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (first, second) = fixture.pipe();
    // Each queued message keeps its references in flight.
    for _ in 0..3 {
        assert_eq!(
            Fixture::send_objects(process, sender, b"x", &[first, second]),
            Ok(1)
        );
    }
    // The third object exceeds the limit after the first two fit, and the
    // failed send must release the two it counted.
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[first, second, first]),
        Err(UnixSocketError::TooManyReferences)
    );
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[first, second]),
        Ok(1)
    );
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[first]),
        Err(UnixSocketError::TooManyReferences)
    );
    // Receiving a message, even discarding its objects, takes them out of
    // flight.
    let (_, received) = fixture.receive_objects(process, reader, 8, 0, false);
    assert!(received.objects_truncated);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[first, second]),
        Ok(1)
    );
}

#[test]
fn peeking_past_the_object_limit_keeps_the_objects_queued() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    // A socket sent over itself.
    let (sender, reader) = fixture.pair(SocketType::Datagram);
    let (carried, carried_peer) = fixture.pair(SocketType::Stream);
    assert_eq!(
        Fixture::send_objects(process, sender, b"x", &[reader, carried]),
        Ok(1)
    );
    fixture.close(carried);
    let (_, peeked) = fixture.receive_objects(process, reader, 8, 0, true);
    assert!(peeked.objects_truncated);
    let (_, peeked) = fixture.receive_objects(process, reader, 8, 1, true);
    assert_eq!(peeked.objects.len(), 1);
    assert!(peeked.objects_truncated);
    fixture.close(peeked.objects[0]);
    assert_eq!(fixture.references(), 2);
    assert!(!fixture.hung_up(carried_peer));
    fixture.close(reader);
    assert_eq!(fixture.references(), 0);
    assert!(fixture.hung_up(carried_peer));
}

/// Checks that `operation`, which makes `watched` ready for `expected`,
/// delivers that before it completes even while another thread delivers an
/// older sample.
fn check_delivery_under_contention(
    fixture: &Arc<Fixture>,
    watched: GuestFd,
    expected: ReadinessFlags,
    operation: impl FnOnce(&Fixture) + Send + 'static,
) {
    let hold = HoldNextDelivery::watch(&fixture.process, watched);
    let (entered, release) = hold.arm();
    let socket = fixture.socket(watched).upgrade().unwrap();
    // The threads are not joined, so a deadlock fails the test.
    let (publisher_done, published) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        socket.publish();
        publisher_done.send(()).unwrap();
    });
    entered.recv_timeout(TIMEOUT).unwrap();
    let (done, completed) = std::sync::mpsc::channel();
    let operating = Arc::clone(fixture);
    let watching = Arc::clone(&hold);
    std::thread::spawn(move || {
        operation(&operating);
        done.send(*watching.delivered.lock()).unwrap();
    });
    wait_until(|| fixture.readiness(watched).contains(expected));
    // An operation that does not wait for the held delivery completes now.
    let early = completed.recv_timeout(GRACE);
    release.send(()).unwrap();
    let delivered = early.or_else(|_| completed.recv_timeout(TIMEOUT)).unwrap();
    assert!(
        delivered.is_some_and(|ready| ready.contains(expected)),
        "completed with {delivered:?} delivered, not {expected:?}"
    );
    published.recv_timeout(TIMEOUT).unwrap();
    let last = *hold.delivered.lock();
    assert!(
        last.is_some_and(|ready| ready.contains(expected)),
        "the older sample was delivered last: {last:?}"
    );
}

#[test]
fn sends_deliver_their_readiness_while_another_publication_is_underway() {
    let fixture = Arc::new(Fixture::new());
    let (sender, reader) = fixture.pair(SocketType::Stream);
    check_delivery_under_contention(&fixture, reader, ReadinessFlags::READ, move |fixture| {
        assert_eq!(fixture.send(sender, b"x").unwrap(), Ok(1));
    });
}

#[test]
fn releases_deliver_hang_ups_while_another_publication_is_underway() {
    let fixture = Arc::new(Fixture::new());
    let (peer, watched) = fixture.pair(SocketType::Stream);
    check_delivery_under_contention(&fixture, watched, ReadinessFlags::HANGUP, move |fixture| {
        fixture.close(peer);
    });

    // A receive that discards the last reference to the peer.
    let (peer, watched) = fixture.pair(SocketType::Stream);
    let (channel, channel_reader) = fixture.pair(SocketType::Stream);
    Fixture::send_objects(&fixture.process, channel, b"x", &[peer]).unwrap();
    fixture.close(peer);
    check_delivery_under_contention(&fixture, watched, ReadinessFlags::HANGUP, move |fixture| {
        let (data, received) =
            fixture.receive_objects(&fixture.process, channel_reader, 1, 0, false);
        assert_eq!(data, b"x");
        assert!(received.objects_truncated);
    });
}

/// Sends `data` with the descriptors `fds` through the operation the
/// protocol dispatches, which keeps a blocked send's descriptors for its
/// retry.
fn unix_send(
    process: &BrokerProcess,
    target: FdIoTarget,
    fds: &[GuestFd],
    data: &[u8],
) -> FdResponse {
    let task = process.initial_task().unwrap();
    let mut buffer: Vec<u8> = fds
        .iter()
        .flat_map(|fd| fd.0.to_le_bytes())
        .chain(data.iter().copied())
        .collect();
    task.unix_fd(
        task.io_target(target).unwrap(),
        UnixOperation::Send {
            fds: u8::try_from(fds.len()).unwrap(),
            address_length: 0,
            user: USER,
            nonblocking: false,
            more: false,
        },
        Some(&mut buffer),
    )
    .unwrap()
}

#[test]
fn blocked_sends_keep_the_descriptors_they_carry() {
    let fixture = Fixture::new();
    let process = &fixture.process;
    for kind in [SocketType::Datagram, SocketType::SeqPacket] {
        let (sender, receiver) = fixture.pair(kind);
        let fill = || {
            assert_eq!(
                fixture.send(sender, &vec![0; CAPACITY]).unwrap(),
                Ok(CAPACITY)
            );
        };
        fill();
        let (carried, carried_peer) = fixture.pair(SocketType::Stream);
        let FdResponse::SocketWouldBlock { retry, .. } =
            unix_send(process, sender.into(), &[carried], b"x")
        else {
            panic!("expected a blocked send");
        };
        // The retry sends the original socket, not what replaces its number.
        fixture.close(carried);
        let (pipe, _) = fixture.pipe();
        assert_eq!(pipe, carried);
        let capacity = u32::try_from(CAPACITY).unwrap();
        assert_eq!(fixture.receive_data(receiver, capacity).len(), CAPACITY);
        assert_eq!(
            unix_send(process, FdIoTarget::Retry(retry), &[carried], b"x"),
            FdResponse::Io(1)
        );
        let (data, message) = fixture.receive_objects(process, receiver, 8, 1, false);
        assert_eq!(data, b"x");
        let [installed] = message.objects[..] else {
            panic!("expected one object, got {:?}", message.objects);
        };
        assert_eq!(fixture.send(carried_peer, b"peer"), Ok(Ok(4)));
        assert_eq!(fixture.receive_data(installed, 8), b"peer");

        // Abandoning a blocked send releases what it carried.
        fill();
        let (abandoned, abandoned_peer) = fixture.pair(SocketType::Stream);
        let FdResponse::SocketWouldBlock { retry, .. } =
            unix_send(process, sender.into(), &[abandoned], b"x")
        else {
            panic!("expected a blocked send");
        };
        fixture.close(abandoned);
        assert!(!fixture.hung_up(abandoned_peer));
        process.initial_task().unwrap().cancel_fd_io(retry).unwrap();
        assert!(fixture.hung_up(abandoned_peer));
    }
}
