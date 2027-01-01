// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Write as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::time::{Duration, Instant};

use litebox_broker_local::BrokerLocal;
use litebox_broker_protocol::fd::{
    FdCreate, FdIoMode, FdIoTarget, FdOperation, FdRequest, FdResponse, GuestFd, IoTarget,
};
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::process::{AllocateChildRequest, ProcessStartupData};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::shared_buffer::{
    SHARED_BUFFER_POOL_SIZE, SharedBufferSequence, SharedBufferSlotIndex,
};
#[cfg(target_os = "linux")]
use litebox_broker_protocol::{
    fd::{
        FdSocketAddress, FdSocketOperation as Op, SocketBuffer, SocketDestination, SocketReceive,
        SocketSend, SocketTarget,
    },
    fs::FileUser,
    socket::{AddressFamily, CreateSocketRequest, IpProtocol, SocketType},
};
use litebox_broker_transport::channel::LocalCallChannel;
use litebox_broker_transport::control_ring::{ControlRing, ControlRingLayout};
use litebox_broker_transport::shared_memory::SharedMemory;
#[cfg(target_os = "linux")]
use litebox_broker_transport_linux_userland::unix_socket::UnixStreamLocalSetupChannel;
#[cfg(windows)]
use litebox_broker_transport_windows_userland::named_pipe::WindowsNamedPipeLocalSetupChannel;

const RUNNER_ARGUMENT: &str = "broker-userland-test-runner";
#[cfg(target_os = "linux")]
const NETWORK_RUNNER_ARGUMENT: &str = "broker-userland-network-test-runner";
#[cfg(target_os = "linux")]
const HELD_CONTROL_STREAM_RUNNER_ARGUMENT: &str = "broker-userland-held-control-stream-runner";
const CHILD_START_RUNNER_ARGUMENT: &str = "broker-userland-child-start-runner";
const EXIT_BEFORE_CONNECT: &str = "broker-userland-exit-before-connect";
const EXIT_DURING_SETUP: &str = "broker-userland-exit-during-setup";
#[cfg(target_os = "linux")]
const SLOW_SETUP: &str = "broker-userland-slow-setup";
const BROKER_PROCESS_TIMEOUT: Duration = Duration::from_secs(30);

fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.iter().any(|arg| arg == "--list") {
        if !args.iter().any(|arg| arg == "--ignored") {
            println!("userland_broker: test");
        }
        return;
    }
    if args
        .first()
        .is_some_and(|arg| arg == OsStr::new("--unstable"))
    {
        run_fake_runner(&args);
    } else {
        run_parent_test();
    }
}

fn create_eventfd<Channel: LocalCallChannel>(
    local: &BrokerLocal<Channel>,
    initial_count: u64,
) -> GuestFd
where
    Channel::Error: std::fmt::Debug,
{
    let response = local
        .fd_request(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Create {
                object: FdCreate::Event {
                    initial_count,
                    flags: FileOpenFlags::NONE,
                    semaphore: false,
                },
                cloexec: false,
            },
        })
        .unwrap();
    let FdResponse::Installed { first, .. } = response else {
        panic!("unexpected eventfd response: {response:?}");
    };
    first
}

fn run_parent_test() {
    // This custom-harness integration test uses its own executable as the broker's
    // runner. Cargo starts this executable without broker args, so it runs the
    // parent path here. The broker then starts the same executable with the real
    // runner argv (`--unstable --broker-control-channel <path>`), which runs
    // `run_fake_runner`.
    let test_executable = std::env::current_exe().unwrap();
    let mut event_command = Command::new(env!("CARGO_BIN_EXE_litebox-broker-userland"));
    event_command
        .arg("--runner")
        .arg(&test_executable)
        .arg(RUNNER_ARGUMENT);
    wait_for_broker(event_command);

    let child_marker = unique_child_marker_path();
    let mut child_command = Command::new(env!("CARGO_BIN_EXE_litebox-broker-userland"));
    child_command
        .arg("--unstable")
        .arg("--allow-process-duplication")
        .arg("--runner")
        .arg(&test_executable)
        .arg(CHILD_START_RUNNER_ARGUMENT)
        .arg(&child_marker);
    wait_for_broker(child_command);
    let child_result = std::fs::read_to_string(&child_marker).unwrap();
    assert!(child_result.starts_with("ready:"));
    assert!(child_result.ends_with("\nstarted\nfinished\n"));
    std::fs::remove_file(child_marker).unwrap();

    for (mode, expected_error) in [
        (EXIT_BEFORE_CONNECT, "runner exited before connecting"),
        (
            EXIT_DURING_SETUP,
            "runner closed before control-ring setup acknowledgement",
        ),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_litebox-broker-userland"));
        command
            .arg("--runner")
            .arg(&test_executable)
            .arg(mode)
            .stderr(std::process::Stdio::piped());
        let (status, stderr) = wait_for_broker_exit(command);
        assert!(!status.success());
        assert!(
            stderr.contains(expected_error),
            "unexpected broker error: {stderr}"
        );
    }

    #[cfg(target_os = "linux")]
    run_slow_setup_test(&test_executable);
    #[cfg(target_os = "linux")]
    run_network_test(&test_executable);
    #[cfg(target_os = "linux")]
    run_held_control_stream_test(&test_executable);
}

#[cfg(target_os = "linux")]
fn run_slow_setup_test(test_executable: &Path) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_litebox-broker-userland"));
    command
        .arg("--runner")
        .arg(test_executable)
        .arg(SLOW_SETUP)
        .stderr(std::process::Stdio::piped());
    let (status, stderr) = wait_for_broker_exit(command);
    assert!(status.success(), "broker failed with {status}: {stderr}");
}

#[cfg(target_os = "linux")]
fn run_network_test(test_executable: &Path) {
    let gateway = std::net::Ipv4Addr::new(10, 0, 2, 1);
    let tcp_listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let udp_socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp_socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let udp_port = udp_socket.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (_stream, peer_address) = tcp_listener.accept().unwrap();
        assert!(peer_address.ip().is_loopback());

        let mut request = [0; 16];
        let (received, source) = udp_socket.recv_from(&mut request).unwrap();
        assert_eq!(&request[..received], b"gateway request");
        udp_socket.send_to(b"gateway reply", source).unwrap();
    });
    let mut network_command = Command::new(env!("CARGO_BIN_EXE_litebox-broker-userland"));
    network_command
        .args(["--guest-ipv4", "192.0.2.9"])
        .arg("--allow-tcp-destination")
        .arg(format!("{gateway}/32:{tcp_port}"))
        .arg("--allow-udp-destination")
        .arg(format!("{gateway}/32:{udp_port}"))
        .arg("--runner")
        .arg(test_executable)
        .arg(NETWORK_RUNNER_ARGUMENT)
        .arg(tcp_port.to_string())
        .arg(udp_port.to_string());
    wait_for_broker(network_command);
    server.join().unwrap();
}

/// Checks that the broker ends once its runner is killed while another process still holds the
/// runner's control stream open, as a native fork clone that kept it could.
#[cfg(target_os = "linux")]
fn run_held_control_stream_test(test_executable: &Path) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_litebox-broker-userland"));
    command
        .arg("--runner")
        .arg(test_executable)
        .arg(HELD_CONTROL_STREAM_RUNNER_ARGUMENT)
        .stderr(std::process::Stdio::piped());
    let (status, stderr) = wait_for_broker_exit(command);
    assert!(!status.success());
    assert!(
        stderr.contains("runner exited with signal: 9"),
        "unexpected broker error: {stderr}"
    );
}

fn wait_for_broker(command: Command) {
    let (status, _) = wait_for_broker_exit(command);
    assert!(status.success(), "broker failed with {status}");
}

/// Waits for the broker that `command` starts to exit, returning its status and its standard
/// error if piped.
fn wait_for_broker_exit(mut command: Command) -> (ExitStatus, String) {
    let mut broker = ChildGuard {
        child: command.spawn().unwrap(),
    };

    let deadline = Instant::now() + BROKER_PROCESS_TIMEOUT;
    while Instant::now() < deadline {
        if let Some(status) = broker.child.try_wait().unwrap() {
            let mut stderr = String::new();
            if let Some(mut pipe) = broker.child.stderr.take() {
                std::io::Read::read_to_string(&mut pipe, &mut stderr).unwrap();
            }
            return (status, stderr);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for broker to stop");
}

fn run_fake_runner(args: &[OsString]) {
    assert_eq!(
        args.first().map(OsString::as_os_str),
        Some(OsStr::new("--unstable"))
    );
    assert_eq!(
        args.get(1).map(OsString::as_os_str),
        Some(OsStr::new("--broker-control-channel"))
    );

    let mode = args.get(3).and_then(|argument| argument.to_str());
    if mode == Some(EXIT_BEFORE_CONNECT) {
        std::process::exit(1);
    }

    let control_channel = args.get(2).unwrap();
    #[cfg(target_os = "linux")]
    let control_stream =
        std::os::unix::net::UnixStream::connect(Path::new(control_channel)).unwrap();
    #[cfg(target_os = "linux")]
    let setup_channel =
        UnixStreamLocalSetupChannel::from_connected(control_stream.try_clone().unwrap());
    #[cfg(windows)]
    let setup_channel = WindowsNamedPipeLocalSetupChannel::connect(
        control_channel,
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap();

    #[cfg(target_os = "linux")]
    if mode == Some(SLOW_SETUP) {
        // Delay the handshake until after the old broker timeout.
        std::thread::sleep(Duration::from_secs(6));
    }
    let (local, startup, memory) = BrokerLocal::negotiate(setup_channel, |mut setup| {
        #[cfg(target_os = "linux")]
        let (shared_memory, control_memory, process_image) = {
            let shared_memory = setup.receive_memfd(SHARED_BUFFER_POOL_SIZE)?;
            let control_memory = setup.receive_control_ring(ControlRingLayout::MULTI_LANE)?;
            let _shared_objects = setup.receive_shared_object_channel()?;
            let process_image = setup.receive_process_image()?;
            (shared_memory, control_memory, process_image)
        };
        #[cfg(windows)]
        let (shared_memory, control_memory, process_image) = {
            let shared_memory = setup.receive_shared_memory(SHARED_BUFFER_POOL_SIZE)?;
            let control_memory = setup.receive_control_ring(ControlRingLayout::MULTI_LANE)?;
            let process_image = setup.receive_process_image()?;
            (shared_memory, control_memory, process_image)
        };
        assert!(process_image.is_none());
        if mode == Some(EXIT_DURING_SETUP) {
            // The broker has authenticated us and sent the setup objects, but
            // is still waiting for the control-ring acknowledgement.
            std::process::exit(1);
        }
        let control_ring = ControlRing::new(control_memory, ControlRingLayout::MULTI_LANE)
            .map_err(|error| {
                std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!("invalid test control ring: {error:?}"),
                )
            })?;
        #[cfg(target_os = "linux")]
        let (call_channel, _notifications, _shutdown) = setup.into_active(control_ring, || {})?;
        #[cfg(windows)]
        let (call_channel, _notifications) = setup.into_active(control_ring)?;
        let memory = Arc::new(shared_memory);
        Ok((call_channel, memory.clone(), memory))
    })
    .unwrap();
    if let Some(bootstrap) = startup {
        run_fake_child(local, bootstrap);
        return;
    }
    let local = Arc::new(local);

    #[cfg(target_os = "linux")]
    if mode == Some(SLOW_SETUP) {
        create_eventfd(&local, 0);
        return;
    }

    #[cfg(target_os = "linux")]
    if args.get(3).and_then(|argument| argument.to_str())
        == Some(HELD_CONTROL_STREAM_RUNNER_ARGUMENT)
    {
        assert_eq!(args.len(), 4, "unexpected runner arguments: {args:?}");
        // The holder keeps the control stream open until the broker shuts it down.
        #[expect(
            clippy::zombie_processes,
            reason = "the holder outlives this runner, so its new parent reaps it"
        )]
        Command::new("cat")
            .stdin(std::os::fd::OwnedFd::from(control_stream))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        create_eventfd(&local, 0);
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL)
            .unwrap();
        unreachable!("the runner killed itself");
    }
    #[cfg(target_os = "linux")]
    drop(control_stream);

    #[cfg(target_os = "linux")]
    if args.get(3).and_then(|argument| argument.to_str()) == Some(NETWORK_RUNNER_ARGUMENT) {
        assert_eq!(args.len(), 6, "unexpected runner arguments: {args:?}");
        let tcp_port = args[4].to_str().unwrap().parse::<u16>().unwrap();
        let udp_port = args[5].to_str().unwrap().parse::<u16>().unwrap();
        let gateway = std::net::Ipv4Addr::new(10, 0, 2, 1);
        let fd_request = |operation| {
            local
                .fd_request(FdRequest {
                    io: IoTarget::Caller,
                    operation,
                })
                .unwrap()
        };
        let create = |socket_type, protocol| {
            let FdResponse::Installed { first, .. } = fd_request(FdOperation::Create {
                object: FdCreate::Inet(CreateSocketRequest {
                    address_family: AddressFamily::Ipv4,
                    socket_type,
                    protocol,
                    flags: FileOpenFlags::NONE,
                }),
                cloexec: false,
            }) else {
                panic!("expected installed socket")
            };
            first
        };
        let tcp = create(SocketType::Stream, IpProtocol::Tcp);
        let mut socket = tcp.into();
        let operation = Op::Connect {
            address: Some(FdSocketAddress::Inet(std::net::SocketAddrV4::new(
                gateway, tcp_port,
            ))),
            restart: false,
            user: FileUser::ROOT,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match fd_request(FdOperation::Socket { socket, operation }) {
                FdResponse::Done => break,
                FdResponse::InetWouldBlock { retry, .. } if Instant::now() < deadline => {
                    socket = SocketTarget::Retry(retry);
                    std::thread::sleep(Duration::from_millis(10));
                }
                response => panic!("unexpected connect response: {response:?}"),
            }
        }
        let FdResponse::InetName(Some(source)) = fd_request(FdOperation::Socket {
            socket: tcp.into(),
            operation: Op::Name {
                peer: false,
                buffer: SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], 0).unwrap(),
            },
        }) else {
            panic!("expected the TCP source address");
        };
        assert_eq!(source.ip().octets(), [192, 0, 2, 9]);
        assert!(matches!(
            fd_request(FdOperation::Close(tcp)),
            FdResponse::Closed { retired: Some(_) }
        ));

        let udp = create(SocketType::Datagram, IpProtocol::Udp);
        let mut request = *b"gateway request";
        let sequence = |slot, length: usize| {
            SharedBufferSequence::new(&[SharedBufferSlotIndex(slot)], length.try_into().unwrap())
                .unwrap()
        };
        let sent = local
            .fd_socket_io(
                IoTarget::Caller,
                FdOperation::Socket {
                    socket: udp.into(),
                    operation: Op::Send {
                        buffer: SocketBuffer::new(sequence(0, request.len())).unwrap(),
                        send: SocketSend {
                            destination: SocketDestination::Inet(std::net::SocketAddrV4::new(
                                gateway, udp_port,
                            )),
                            nonblocking: true,
                            valid: u32::try_from(request.len()).unwrap(),
                            ..SocketSend::default()
                        },
                    },
                },
                &mut request,
            )
            .unwrap();
        assert_eq!(sent, FdResponse::Io(request.len().try_into().unwrap()));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut reply = [0; 16];
        let mut socket = udp.into();
        let received = loop {
            let length = u32::try_from(reply.len()).unwrap();
            match local
                .fd_socket_io(
                    IoTarget::Caller,
                    FdOperation::Socket {
                        socket,
                        operation: Op::Receive {
                            buffer: SocketBuffer::new(sequence(1, reply.len())).unwrap(),
                            receive: SocketReceive {
                                capacity: length,
                                writable: length,
                                ..SocketReceive::default()
                            },
                        },
                    },
                    &mut reply,
                )
                .unwrap()
            {
                FdResponse::InetDatagram(received) => break received,
                FdResponse::InetWouldBlock { retry, .. } if Instant::now() < deadline => {
                    socket = SocketTarget::Retry(retry);
                    std::thread::sleep(Duration::from_millis(10));
                }
                response => panic!("unexpected UDP receive response: {response:?}"),
            }
        };
        assert_eq!(&reply[..received.received as usize], b"gateway reply");
        assert_eq!(
            received.source_address,
            std::net::SocketAddrV4::new(gateway, udp_port)
        );
        assert!(matches!(
            fd_request(FdOperation::Close(udp)),
            FdResponse::Closed { retired: Some(_) }
        ));
        return;
    }
    if args.get(3).and_then(|argument| argument.to_str()) == Some(CHILD_START_RUNNER_ARGUMENT) {
        assert_eq!(args.len(), 5, "unexpected runner arguments: {args:?}");
        let marker = Path::new(&args[4]);
        let bootstrap = marker.to_str().unwrap().as_bytes();
        let failed = local
            .allocate_child_process(AllocateChildRequest::new(local.initial_thread_id()))
            .unwrap();
        local
            .start_child_process(
                failed.process_id,
                SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], 0).unwrap(),
                &[],
            )
            .unwrap();
        assert_ne!(failed.process_id.0, failed.initial_thread_id.0);
        let started = local
            .allocate_child_process(AllocateChildRequest::new(local.initial_thread_id()))
            .unwrap();
        local
            .start_child_process(
                started.process_id,
                SharedBufferSequence::new(
                    &[SharedBufferSlotIndex(0)],
                    bootstrap.len().try_into().unwrap(),
                )
                .unwrap(),
                bootstrap,
            )
            .unwrap();
        assert_ne!(started.process_id.0, started.initial_thread_id.0);
        wait_for_marker(
            marker,
            &format!("ready:{}\nstarted\nfinished\n", started.process_id.0),
        );
        return;
    }
    assert_eq!(
        args.get(3).map(OsString::as_os_str),
        Some(OsStr::new(RUNNER_ARGUMENT))
    );
    assert_eq!(args.len(), 4, "unexpected runner arguments: {args:?}");

    let start = Arc::new(std::sync::Barrier::new(17));
    let callers = (0..16)
        .map(|initial_count| {
            let local = Arc::clone(&local);
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                create_eventfd(&local, initial_count)
            })
        })
        .collect::<Vec<_>>();
    start.wait();
    let mut concurrent_fds = callers
        .into_iter()
        .map(|caller| caller.join().unwrap())
        .collect::<Vec<_>>();
    concurrent_fds.sort_unstable();
    concurrent_fds.dedup();
    assert_eq!(concurrent_fds.len(), 16);

    let fd = create_eventfd(&local, 0);
    let poll = || {
        use litebox_broker_protocol::fd::{FdPollEvent, FdPollState};
        let mut bitmap = vec![0; (fd.0 as usize / 8) + 1];
        bitmap[fd.0 as usize / 8] = 1 << (fd.0 % 8);
        let buffer = SharedBufferSequence::new(
            &[SharedBufferSlotIndex(0)],
            FdPollEvent::SIZE.max(bitmap.len()).try_into().unwrap(),
        )
        .unwrap();
        let mut events = Vec::new();
        local
            .poll_fds(IoTarget::Caller, 1, buffer, &bitmap, &mut events)
            .unwrap();
        let [event] = events.as_slice() else {
            panic!("expected one poll record");
        };
        let FdPollState::Ready { flags, .. } = event.state else {
            panic!("expected eventfd readiness");
        };
        assert_eq!(event.fd, fd);
        flags
    };
    assert_eq!(poll(), ReadinessFlags::WRITE);
    let buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], 8).unwrap();
    assert_eq!(
        local
            .fd_io(
                IoTarget::Caller,
                FdIoTarget::from(fd),
                buffer,
                FdIoMode::Write { valid: 8 },
                false,
                &mut 1u64.to_ne_bytes()
            )
            .unwrap(),
        FdResponse::Io(8)
    );
    assert_eq!(poll(), ReadinessFlags::READ | ReadinessFlags::WRITE);

    let FdResponse::Installed {
        first: reader,
        second: Some(writer),
        ..
    } = local
        .fd_request(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Create {
                object: FdCreate::Pipe {
                    capacity: 64,
                    atomic_write_size: 16,
                    flags: FileOpenFlags::NONBLOCKING,
                },
                cloexec: false,
            },
        })
        .unwrap()
    else {
        panic!("expected a pipe pair")
    };
    let mut data = *b"shared pipe data";
    let len = data.len().try_into().unwrap();
    let write_buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], len).unwrap();
    // Even with more data to send, nonblocking I/O must not retain the open file.
    assert_eq!(
        local
            .fd_io(
                IoTarget::Caller,
                FdIoTarget::from(writer),
                write_buffer,
                FdIoMode::Write {
                    valid: write_buffer.length()
                },
                true,
                &mut data
            )
            .unwrap(),
        FdResponse::Io(len)
    );
    let mut received = [0; 16];
    let read_buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(1)], len).unwrap();
    assert_eq!(
        local
            .fd_io(
                IoTarget::Caller,
                FdIoTarget::from(reader),
                read_buffer,
                FdIoMode::Read,
                false,
                &mut received
            )
            .unwrap(),
        FdResponse::Io(len)
    );
    assert_eq!(received, data);
    check_key_transfers(&local, memory.as_ref());
    drop(local);
}

fn check_key_transfers<C: LocalCallChannel>(local: &BrokerLocal<C>, memory: &dyn SharedMemory)
where
    C::Error: std::fmt::Debug,
{
    use litebox_broker_protocol::key::{KeyFormat, KeyScope, KeyType};

    let slot = SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], 10).unwrap();
    let assert_wiped = || {
        let mut bytes = [0xff; 10];
        memory.read(0, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 10]);
    };
    let name = b"a\0b\xff";
    let key = local
        .add_key(KeyScope::Session, KeyType::Data, slot, name, b"secret")
        .unwrap()
        .unwrap();
    assert_wiped();
    for (format, expected) in [
        (KeyFormat::Raw, b"secret".as_slice()),
        (KeyFormat::Name, name),
    ] {
        let mut output = [0; 10];
        let n = local
            .read_key(key, format, slot, &mut output)
            .unwrap()
            .unwrap();
        assert_eq!(&output[..n], expected);
        assert_wiped();
    }
}

fn run_fake_child(local: BrokerLocal<impl LocalCallChannel>, bootstrap: ProcessStartupData) {
    if bootstrap.payload.is_empty() {
        return;
    }
    let marker = Path::new(std::str::from_utf8(&bootstrap.payload).unwrap());
    std::fs::write(marker, format!("ready:{}\n", local.process_id().0)).unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(marker)
        .unwrap()
        .write_all(b"started\n")
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    std::fs::OpenOptions::new()
        .append(true)
        .open(marker)
        .unwrap()
        .write_all(b"finished\n")
        .unwrap();
}

fn wait_for_marker(path: &Path, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::read_to_string(path) {
            Ok(contents) if contents == expected => return,
            Ok(_) | Err(_) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => panic!(
                "timed out waiting for child marker {}: {result:?}",
                path.display()
            ),
        }
    }
}

fn unique_child_marker_path() -> std::path::PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "litebox-child-start-{}-{nonce}",
        std::process::id()
    ))
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_status))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
