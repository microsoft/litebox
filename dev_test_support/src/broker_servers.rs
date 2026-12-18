// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Host servers for `litebox_runner_linux_userland/tests/{udp,tcp}_broker*.c`, which take their
//! ports as arguments. Each function serves one run of its program.

use std::any::Any;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::net::{refusing_tcp_address_at, refusing_udp_address_at};

/// How long a server waits for the program's next datagram, once it sent the first.
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// Where servers bind: consecutive ports from a first one, or any free ones.
#[derive(Clone, Copy, Debug)]
pub struct Binding {
    address: Ipv4Addr,
    /// 0 for any free port; `None` once all are taken.
    next_port: Option<u16>,
}

impl Binding {
    /// Any free ports at `address`.
    pub fn any_port(address: Ipv4Addr) -> Self {
        Self {
            address,
            next_port: Some(0),
        }
    }

    /// Ports from `first` on, at `address`.
    ///
    /// # Panics
    ///
    /// If `first` is 0.
    pub fn ports_from(address: Ipv4Addr, first: u16) -> Self {
        assert_ne!(first, 0, "the first port must be nonzero");
        Self {
            address,
            next_port: Some(first),
        }
    }

    fn next(&mut self) -> SocketAddrV4 {
        let port = self.next_port.expect("ports left");
        if port != 0 {
            self.next_port = port.checked_add(1);
        }
        SocketAddrV4::new(self.address, port)
    }
}

/// A TCP listener at `address`, and its port.
fn tcp_listener(address: SocketAddrV4) -> (TcpListener, u16) {
    let listener = TcpListener::bind(address).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// What a server keeps open for the run.
type Held = Box<dyn Any + Send>;

/// The servers of one run of a program.
#[must_use = "the servers stop checking once dropped"]
pub struct Servers {
    ports: Vec<u16>,
    threads: Vec<JoinHandle<Held>>,
    held: Vec<Held>,
}

impl Servers {
    fn new(ports: Vec<u16>) -> Self {
        Self {
            ports,
            threads: Vec::new(),
            held: Vec::new(),
        }
    }

    /// The program's arguments: its servers' ports, in order.
    pub fn args(&self) -> Vec<String> {
        self.ports.iter().map(u16::to_string).collect()
    }

    /// Whether [`Self::join`] would not wait.
    pub fn finished(&self) -> bool {
        self.threads.iter().all(JoinHandle::is_finished)
    }

    /// Waits for the servers, once the program ran, then closes what they keep open.
    ///
    /// # Panics
    ///
    /// If a server's checks failed.
    pub fn join(self) {
        let mut held = self.held;
        for thread in self.threads {
            match thread.join() {
                Ok(kept) => held.push(kept),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        drop(held);
    }
}

/// Closes `stream` with a reset.
fn reset(stream: TcpStream) {
    socket2::SockRef::from(&stream)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
}

/// For `udp_broker`.
///
/// # Panics
///
/// If a socket cannot be bound.
pub fn udp_broker(binding: &mut Binding) -> Servers {
    let server = UdpSocket::bind(binding.next()).unwrap();
    let port = server.local_addr().unwrap().port();
    let (refusing, refused_address) = refusing_udp_address_at(binding.next());
    let mut servers = Servers::new(vec![port, refused_address.port()]);
    servers.held.push(Box::new(refusing));
    servers.threads.push(std::thread::spawn(move || {
        let mut packet = [0_u8; 64];
        let (received, client) = server.recv_from(&mut packet).unwrap();
        assert_eq!(&packet[..received], b"unconnected");
        server.send_to(b"0123456789", client).unwrap();
        server.set_read_timeout(Some(REPLY_TIMEOUT)).unwrap();
        let mut exchange = |expected: &[u8], reply: &[u8]| {
            let (received, source) = server.recv_from(&mut packet).unwrap();
            assert_eq!(&packet[..received], expected);
            assert_eq!(source, client);
            server.send_to(reply, client).unwrap();
        };
        exchange(b"read", b"abcdefghij");
        exchange(b"readv", b"abcdefghij");
        exchange(b"readv-fault", b"abcdefghij");
        exchange(b"", b"");
        exchange(b"connected", b"connected-reply");
        exchange(b"writev", b"writev-reply");
        exchange(b"explicit", b"explicit-reply");

        let mut maximum = vec![0_u8; 65_507];
        let (received, source) = server.recv_from(&mut maximum).unwrap();
        assert_eq!(received, maximum.len());
        assert!(maximum.iter().all(|byte| *byte == 0x5a));
        assert_eq!(source, client);
        server.send_to(b"maximum-reply", client).unwrap();
        // The largest that a link of passt's MTU carries unfragmented, and a reply as large.
        let (received, source) = server.recv_from(&mut maximum).unwrap();
        assert_eq!(received, 65_492);
        assert!(maximum[..received].iter().all(|byte| *byte == 0xa5));
        assert_eq!(source, client);
        maximum[..received].fill(0x5a);
        server.send_to(&maximum[..received], client).unwrap();

        let (received, source) = server.recv_from(&mut packet).unwrap();
        assert_eq!(&packet[..received], b"preserved");
        assert_eq!(source, client);
        server.send_to(b"preserved-reply", client).unwrap();
        Box::new(()) as Held
    }));
    servers
}

/// For `tcp_broker`.
///
/// # Panics
///
/// If the listener cannot be bound.
pub fn tcp_broker(binding: &mut Binding) -> Servers {
    const REQUEST_SIZE: usize = 65_536;
    const RESPONSE_SIZE: usize = 600_000;
    const BACKPRESSURE_SIZE: usize = 8 * 1024 * 1024;

    let (listener, port) = tcp_listener(binding.next());
    let mut servers = Servers::new(vec![port]);
    servers.threads.push(std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = vec![0; REQUEST_SIZE];
        stream.read_exact(&mut request).unwrap();
        assert!(request.iter().all(|byte| *byte == 0x5a));
        stream.write_all(&[0x11; 16]).unwrap();
        stream.write_all(&vec![0xa5; 20_000]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        stream
            .write_all(&vec![0xa5; RESPONSE_SIZE - 20_000])
            .unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let mut backpressure = vec![0; BACKPRESSURE_SIZE];
        stream.read_exact(&mut backpressure).unwrap();
        assert!(backpressure.iter().all(|byte| *byte == 0x3c));
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);

        for _ in 0..3 {
            let (reset_stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(20));
            reset(reset_stream);
        }
        let (mut partial_reset_stream, _) = listener.accept().unwrap();
        let mut connected = [0; 1];
        partial_reset_stream.read_exact(&mut connected).unwrap();
        assert_eq!(connected, [0x4c]);
        partial_reset_stream.write_all(&[0x7e]).unwrap();
        reset(partial_reset_stream);

        let (mut fault_stream, _) = listener.accept().unwrap();
        match fault_stream.write_all(&vec![0x6d; 512 * 1024 + 4096]) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe | ErrorKind::NotConnected
                ) => {}
            Err(error) => panic!("failed to write fault response: {error}"),
        }
        Box::new(()) as Held
    }));
    servers
}

/// For `tcp_broker_states`.
///
/// # Panics
///
/// If a socket cannot be bound, or the unanswering listener's queue does not fill.
pub fn tcp_broker_states(binding: &mut Binding) -> Servers {
    let [
        resetting,
        unresponsive,
        refused,
        half_closed,
        open,
        greeting,
    ] = std::array::from_fn(|_| binding.next());
    let (reset_listener, reset_port) = tcp_listener(resetting);
    let reset_server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = reset_listener.accept().unwrap();
            stream.read_exact(&mut [0; 1]).unwrap();
            reset(stream);
        }
        Box::new(()) as Held
    });

    // With its accept queue full, it drops connection requests.
    let unresponsive_address = unresponsive;
    let unresponsive =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    unresponsive.bind(&unresponsive_address.into()).unwrap();
    unresponsive.listen(0).unwrap();
    let unresponsive_address = unresponsive.local_addr().unwrap().as_socket().unwrap();
    let mut queued = Vec::new();
    while let Ok(stream) =
        TcpStream::connect_timeout(&unresponsive_address, Duration::from_millis(200))
    {
        queued.push(stream);
        assert!(queued.len() < 8, "listener accept queue did not fill");
    }

    let (half_closed_listener, half_closed_port) = tcp_listener(half_closed);
    let half_closed_server = std::thread::spawn(move || {
        let streams: Vec<TcpStream> = (0..2)
            .map(|_| {
                let (stream, _) = half_closed_listener.accept().unwrap();
                stream.shutdown(Shutdown::Write).unwrap();
                stream
            })
            .collect();
        Box::new(streams) as Held
    });

    let (greeting_listener, greeting_port) = tcp_listener(greeting);
    let greeting_server = std::thread::spawn(move || {
        let (mut stream, _) = greeting_listener.accept().unwrap();
        stream.write_all(b"hi").unwrap();
        Box::new(stream) as Held
    });

    let (open_listener, open_port) = tcp_listener(open);
    let open_server = std::thread::spawn(move || {
        let streams: Vec<TcpStream> = (0..8).map(|_| open_listener.accept().unwrap().0).collect();
        Box::new(streams) as Held
    });

    let (refusing, refused_address) = refusing_tcp_address_at(refused);

    let mut servers = Servers::new(vec![
        reset_port,
        unresponsive_address.port(),
        refused_address.port(),
        half_closed_port,
        open_port,
        greeting_port,
    ]);
    servers.threads = vec![
        reset_server,
        half_closed_server,
        open_server,
        greeting_server,
    ];
    servers.held.push(Box::new(unresponsive));
    servers.held.push(Box::new(queued));
    servers.held.push(Box::new(refusing));
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_port_is_given_out() {
        let mut binding = Binding::ports_from(Ipv4Addr::LOCALHOST, u16::MAX - 1);
        assert_eq!(binding.next().port(), u16::MAX - 1);
        assert_eq!(binding.next().port(), u16::MAX);
    }

    #[test]
    #[should_panic(expected = "ports left")]
    fn none_is_given_out_past_the_last_port() {
        let mut binding = Binding::ports_from(Ipv4Addr::LOCALHOST, u16::MAX);
        binding.next();
        binding.next();
    }
}
