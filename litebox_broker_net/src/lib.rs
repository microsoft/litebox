// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest sockets and authorized external network channels: a
//! [`SocketProvider`](litebox_broker_core::socket::SocketProvider) for
//! brokers with a network device but no host network stack to put sockets
//! on, e.g., the LiteBox VM kernel's (a virtio network device). Brokers
//! with a host network stack put their sockets on the host's instead, as
//! `litebox_broker_userland` does. It is `no_std`, with
//! `alloc`.
//!
//! Runner processes' IPv4 TCP and UDP sockets are the broker's (see
//! `litebox_broker_core::socket`), which mediates all their traffic:
//! - To other hosts, through socket channels to the isolated Ethernet
//!   [`Service`], from `10.0.2.15` on a /24 via `10.0.2.1`. Without a device, such
//!   destinations are unreachable. (E.g., with QEMU's user networking, the
//!   gateway is the host: `-netdev user,id=n0,net=10.0.2.0/24,host=10.0.2.1`.)
//!   Packets larger than a frame are fragmented after grant validation.
//! - Between guest sockets (at `127.0.0.1` or [`GUEST_IPV4_ADDRESS`]):
//!   within this provider, as the userland one does. A TCP connection is a
//!   socket pair (see `socket_pair`), queued at its listener until
//!   accepted; a datagram goes to the bound socket's queue. Listening
//!   sockets are only here, as on other broker platforms: the guest is not
//!   reachable from outside.
//!
//! The VM broker and driver never wait on one another under a lock. Channel
//! work runs at [`NetworkSocketProvider::poll`] and after each operation, and
//! the broker must not wait past [`NetworkSocketProvider::next_deadline`].
//! Readiness is published at the end of each run, under the stack's lock, so
//! in the order of the runs. Time is the broker clock.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod channels;
pub mod egress;
pub mod fragment;
mod slots;
mod socket;
mod socket_pair;
mod tcp;
mod udp;

#[cfg(test)]
mod tests;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::GUEST_IPV4_ADDRESS;
use litebox_broker_core::timer::TimerProvider;
use litebox_broker_core::{BrokerError, ProcessKey};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::SocketError;
use slots::Slots;
use spin::Mutex;

use channels::Service;
use socket_pair::SocketPair;

/// The longest frame sent: a 1500-byte IP packet and its Ethernet header.
const ETHERNET_MTU: usize = 1514;

/// The longest frame received: [`ETHERNET_MTU`] and a VLAN tag.
const MAX_FRAME_SIZE: usize = 1518;

/// Whether `address` is the external network's broadcast address, which a
/// guest may not send to: Linux needs `SO_BROADCAST` for that, which the
/// broker protocol does not carry (the userland broker's host sockets lack
/// it too). (The core rejects the limited broadcast address itself.)
fn is_broadcast(address: Ipv4Addr) -> bool {
    address.octets()[..3] == GUEST_IPV4_ADDRESS.octets()[..3] && address.octets()[3] == 255
}

/// How long a closed socket may take to end its connection gracefully.
const CLOSE_TIMEOUT: Duration = Duration::from_mins(1);

/// How often a network device that does not wake the broker is polled.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Limit closing sockets separately for TCP and UDP. Beyond the limit,
/// retire the flow with the earliest deadline.
const MAX_CLOSING: usize = 64;

/// The stack is never asked to run sooner than this after it last did, so a
/// deadline it cannot meet (e.g., output the device has no room for) does not
/// keep the CPU.
const MIN_POLL_DELAY: Duration = Duration::from_millis(1);

/// At most this many frames are taken from the device per run, so a flood
/// cannot monopolize the broker.
const MAX_FRAMES_PER_RUN: usize = 32;

/// The broker's sockets (see the crate's docs).
pub struct NetworkSocketProvider(Arc<Shared>);

struct Shared {
    stack: Mutex<Stack>,
    /// The network device does not interrupt.
    polled: bool,
}

impl NetworkSocketProvider {
    /// The socket limits are the broker core's. As for
    /// `UserlandSocketProvider`, guest connections not yet accepted count
    /// against their connecting processes'; unlike there, one whose process
    /// ended stays queued, as on Linux, counting only toward `max_sockets`
    /// (see `Tcp::release_queued`). Time is `timers`' clock. Sockets reach
    /// beyond the guest through `network`, if any. `random` seeds the driver.
    pub fn new(
        max_sockets: usize,
        max_sockets_per_process: usize,
        timers: Arc<dyn TimerProvider>,
        network: Option<&'static dyn Service>,
        random: fn() -> u64,
    ) -> Self {
        let mut stack = Stack::new(timers, random, max_sockets, max_sockets_per_process);
        stack.sockets.channels.link = network;
        Self(Arc::new(Shared {
            stack: Mutex::new(stack),
            polled: network.is_some_and(|n| !n.interrupts()),
        }))
    }

    /// Runs the stack now, e.g., on a network interrupt, or at
    /// [`Self::next_deadline`].
    pub fn poll(&self) {
        self.0.run(|_| ());
    }

    /// When, on the broker's clock, the stack must next run (e.g., to
    /// retransmit, or to poll a network device that does not interrupt), if ever.
    ///
    /// Relative to when the stack last ran, not to now: a caller comparing
    /// it with its own earlier reading of the clock must see it come due.
    pub fn next_deadline(&self) -> Option<Duration> {
        let stack = self.0.stack.lock();
        let last_run = stack.last_run;
        let next = stack
            .sockets
            .channels
            .deadline()
            .map(|next| next.max(last_run.saturating_add(MIN_POLL_DELAY)));
        if self.0.polled {
            earliest(next, Some(last_run.saturating_add(POLL_INTERVAL)))
        } else {
            next
        }
    }
}

impl Shared {
    /// `f`, with the stack; then a run of the stack, so that what `f` queued
    /// goes out at once. Readiness is published before the lock is released,
    /// so in the order of the runs: sinks take each publication for the
    /// socket's current readiness (e.g., an association's replaces one it has
    /// yet to deliver). Publishing must not call back into the provider.
    fn run<R>(&self, f: impl FnOnce(&mut Stack) -> R) -> R {
        let mut stack = self.stack.lock();
        let result = f(&mut stack);
        stack.poll_and_publish();
        result
    }
}

fn earliest(a: Option<Duration>, b: Option<Duration>) -> Option<Duration> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Broker budget for local queues and external channel reservations.
/// The driver has a separate, kernel-limited heap for protocol state.
const MAX_BUFFER_BYTES: usize = 64 * 1024 * 1024;

/// `len` zeroed bytes for a buffer; out of memory fails rather than panics.
fn zeroed(len: usize) -> Result<Vec<u8>, BrokerError> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .map_err(|_| BrokerError::OutOfMemory)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

struct Sockets {
    channels: channels::Channels,
    /// Guest TCP connections, by ID.
    pairs: Slots<SocketPair>,
    /// What UDP queues and bind reservations, guest connections, and TCP sockets'
    /// data held apart (`Tcp::saved`) take, in bytes allocated.
    queued: usize,
}

impl Sockets {
    /// What is left of [`MAX_BUFFER_BYTES`].
    fn room(&self) -> usize {
        MAX_BUFFER_BYTES.saturating_sub(self.queued + self.channels.reserved())
    }
}

/// A broker socket.
struct Entry {
    /// The process it is charged to.
    process: ProcessKey,
    registration: ReadinessRegistration,
    /// Its readiness as last published; see `PlatformSocket::readiness`.
    snapshot: Arc<AtomicU32>,
    kind: Kind,
}

enum Kind {
    Tcp(tcp::Tcp),
    Udp(udp::Udp),
}

impl Entry {
    fn new(process: ProcessKey, registration: ReadinessRegistration, kind: Kind) -> Self {
        Self {
            process,
            registration,
            snapshot: Arc::new(AtomicU32::new(0)),
            kind,
        }
    }

    /// Records `flags` as the snapshot and queues its publication if it
    /// changed, or if `republish` (waking waiters whose condition changed).
    fn update(&self, flags: ReadinessFlags, republish: bool, publications: &mut Vec<Publication>) {
        let changed = self.snapshot.swap(flags.0, Ordering::Relaxed) != flags.0;
        if changed || republish {
            publications.push(Publication {
                registration: self.registration.clone(),
                flags,
                republish: !changed,
            });
        }
    }
}

struct Publication {
    registration: ReadinessRegistration,
    flags: ReadinessFlags,
    republish: bool,
}

struct Stack {
    clock: Arc<dyn TimerProvider>,
    random: fn() -> u64,
    sockets: Sockets,
    entries: Slots<Entry>,
    max_sockets: usize,
    max_sockets_per_process: usize,
    /// When [`Self::poll_and_publish`] last ran.
    last_run: Duration,
    /// Readiness changes, published at the end of the run (see
    /// [`Shared::run`]).
    publications: Vec<Publication>,
}

impl Stack {
    fn new(
        clock: Arc<dyn TimerProvider>,
        random: fn() -> u64,
        max_sockets: usize,
        max_sockets_per_process: usize,
    ) -> Self {
        let now = clock.now();
        Self {
            clock,
            sockets: Sockets {
                channels: channels::Channels::default(),
                pairs: Slots::new(max_sockets),
                queued: 0,
            },
            random,
            entries: Slots::new(max_sockets),
            max_sockets,
            max_sockets_per_process,
            last_run: now,
            publications: Vec::new(),
        }
    }

    fn has_network(&self) -> bool {
        self.sockets.channels.link.is_some()
    }

    fn now(&self) -> Duration {
        self.clock.now()
    }

    /// Adds a socket after `entries.reserve()`, queuing initial readiness
    /// for publication under the same stack lock.
    fn insert(&mut self, entry: Entry, readiness: ReadinessFlags) -> (u64, Arc<AtomicU32>) {
        entry.update(readiness, false, &mut self.publications);
        let snapshot = entry.snapshot.clone();
        let id = self.entries.insert_reserved(entry);
        (id, snapshot)
    }

    // Keep the common tail out of the per-operation Shared::run specializations.
    fn poll_and_publish(&mut self) {
        let now = self.now();
        self.last_run = now;
        self.sockets.channels.poll(now, self.random);
        let room = self.sockets.room();
        for entry in self.entries.values_mut() {
            let (flags, republish) = match &mut entry.kind {
                Kind::Tcp(tcp) => tcp.update(&mut self.sockets, room),
                Kind::Udp(udp) => (udp.readiness(&mut self.sockets), false),
            };
            entry.update(flags, republish, &mut self.publications);
        }
        for publication in self.publications.drain(..) {
            if publication.republish {
                publication.registration.republish(publication.flags);
            } else {
                publication.registration.publish(publication.flags);
            }
        }
    }

    /// How many sockets `process` has, counting guest connections it made
    /// that are not yet accepted; and how many all processes have.
    fn socket_counts(&self, process: ProcessKey) -> (usize, usize) {
        let (mut process_count, mut count) = (0, self.entries.len());
        for entry in self.entries.values() {
            if entry.process == process {
                process_count += 1;
            }
            if let Kind::Tcp(tcp) = &entry.kind {
                for queued in tcp.queued() {
                    count += 1;
                    if queued.process == Some(process) {
                        process_count += 1;
                    }
                }
            }
        }
        (process_count, count)
    }

    /// Charges nothing more to `process`, which ended: the guest connections
    /// it made that are not yet accepted, and the guest datagrams it sent
    /// that are not yet received, stay (see [`tcp::Tcp::release_queued`]
    /// and [`udp::Udp::release_received`]).
    fn close_process(&mut self, process: ProcessKey) {
        for entry in self.entries.values_mut() {
            match &mut entry.kind {
                Kind::Tcp(tcp) => tcp.release_queued(process),
                Kind::Udp(udp) => udp.release_received(process),
            }
        }
    }

    fn retire(&mut self, id: u64) {
        let Some(entry) = self.entries.remove(id) else {
            return;
        };
        match entry.kind {
            Kind::Tcp(tcp) => tcp.retire(self),
            Kind::Udp(udp) => udp.retire(self),
        }
    }
}

/// Linux reports only "hard" errors to a connected UDP socket (without
/// `IP_RECVERR`): those `icmp_err_convert` marks fatal, as `__udp4_lib_err`
/// applies it. Soft ones (e.g., network or host unreachable, codes 0 and 1)
/// are ignored. Errnos the broker protocol lacks map to the nearest it has
/// (`EHOSTDOWN`, `ENONET`: host unreachable; `ENOPROTOOPT`: other).
/// "Fragmentation needed" is not reported: the broker protocol has no
/// `EMSGSIZE`.
fn udp_errno(code: u8) -> Option<SocketError> {
    // By code, as `icmp_err_convert`'s fatal entries: protocol and port
    // unreachable; network unknown and prohibited; host unknown, isolated
    // and prohibited, communication prohibited, precedence violation and
    // cutoff.
    let error = match code {
        2 => SocketError::Other,
        3 => SocketError::ConnectionRefused,
        6 | 9 => SocketError::NetworkUnreachable,
        7 | 8 | 10 | 13..=15 => SocketError::HostUnreachable,
        _ => return None,
    };
    Some(error)
}
