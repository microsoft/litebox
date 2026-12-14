// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A table of a host-addressed guest's socket binds, which holds the guest's sockets to Linux's
//! rules among themselves when they bind and listen, on a host whose sockets do not follow those
//! rules natively.
//!
//! Two binds overlap if their ports are equal and their IP addresses are equal or either is the
//! wildcard address. A bind, or a listen, conflicts with another socket's overlapping bind unless
//! both sockets share their addresses (`SO_REUSEADDR`) and the other socket does not listen. The
//! rules are Linux's for sockets without `SO_REUSEPORT` or a bound device. A UDP socket never
//! listens.
//!
//! For a bind at port 0, or for a connect, the host chooses a port that conflicts with no bind. A
//! connect and an accepted connection take their addresses without a check, including a connect
//! that moves a socket bound at the wildcard address to its exact source address. As on Linux, a
//! connection's port is released once the connection ends, unless its socket was bound there
//! before it connected.
//!
//! The rules leave out connections that linger after they end (`TIME_WAIT`), whose ports Linux
//! keeps from overlapping binds as if their sockets were still bound there.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

/// A transport whose ports are bound apart from the other's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Transport {
    Tcp,
    Udp,
}

/// Identifies a bind in [`GuestBindTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BindId {
    transport: Transport,
    port: u16,
    serial: u64,
}

/// A guest socket's bind at a nonzero port.
pub(super) struct Bind {
    serial: u64,
    pub(super) ip: Ipv4Addr,
    /// The socket shares its address, as `SO_REUSEADDR` says.
    pub(super) reuse_address: bool,
    pub(super) listening: bool,
}

/// The binds of a host's guest sockets, by transport and port.
pub(super) struct GuestBindTable {
    next_serial: u64,
    tcp: BTreeMap<u16, Vec<Bind>>,
    udp: BTreeMap<u16, Vec<Bind>>,
}

impl GuestBindTable {
    pub(super) const fn new() -> Self {
        Self {
            next_serial: 0,
            tcp: BTreeMap::new(),
            udp: BTreeMap::new(),
        }
    }

    /// Whether a socket may bind or listen at `address`, whose port is nonzero, given every bind
    /// but `except`. `reuse_address` says whether the socket shares its address.
    pub(super) fn admits(
        &self,
        transport: Transport,
        address: SocketAddrV4,
        reuse_address: bool,
        except: Option<BindId>,
    ) -> bool {
        let ip = *address.ip();
        self.table(transport)
            .get(&address.port())
            .is_none_or(|binds| {
                binds.iter().all(|bind| {
                    except.is_some_and(|except| except.serial == bind.serial)
                        || !overlap(bind.ip, ip)
                        || (reuse_address && bind.reuse_address && !bind.listening)
                })
            })
    }

    /// Whether the bind `id`, which must not have been removed, may listen.
    pub(super) fn admits_listen(&self, id: BindId) -> bool {
        let reuse_address = self.get(id).reuse_address;
        self.admits(id.transport, self.address(id), reuse_address, Some(id))
    }

    /// Returns the address of the bind `id`, which must not have been removed.
    pub(super) fn address(&self, id: BindId) -> SocketAddrV4 {
        SocketAddrV4::new(self.get(id).ip, id.port)
    }

    /// Records a bind at `address`, whose port is nonzero, that does not listen, without checking
    /// it.
    pub(super) fn insert(
        &mut self,
        transport: Transport,
        address: SocketAddrV4,
        reuse_address: bool,
    ) -> BindId {
        debug_assert_ne!(address.port(), 0);
        let serial = self.next_serial;
        self.next_serial += 1;
        let bind = Bind {
            serial,
            ip: *address.ip(),
            reuse_address,
            listening: false,
        };
        self.table_mut(transport)
            .entry(address.port())
            .or_default()
            .push(bind);
        BindId {
            transport,
            port: address.port(),
            serial,
        }
    }

    /// Returns the bind `id`, which must not have been removed.
    pub(super) fn get(&self, id: BindId) -> &Bind {
        self.table(id.transport)[&id.port]
            .iter()
            .find(|bind| bind.serial == id.serial)
            .expect("a bind is removed only once")
    }

    /// Returns the bind `id`, which must not have been removed.
    pub(super) fn get_mut(&mut self, id: BindId) -> &mut Bind {
        self.table_mut(id.transport)
            .get_mut(&id.port)
            .and_then(|binds| binds.iter_mut().find(|bind| bind.serial == id.serial))
            .expect("a bind is removed only once")
    }

    /// Removes the bind `id`, which must not have been removed.
    pub(super) fn remove(&mut self, id: BindId) {
        let table = self.table_mut(id.transport);
        let binds = table
            .get_mut(&id.port)
            .expect("a bind is removed only once");
        binds.retain(|bind| bind.serial != id.serial);
        if binds.is_empty() {
            table.remove(&id.port);
        }
    }

    fn table(&self, transport: Transport) -> &BTreeMap<u16, Vec<Bind>> {
        match transport {
            Transport::Tcp => &self.tcp,
            Transport::Udp => &self.udp,
        }
    }

    fn table_mut(&mut self, transport: Transport) -> &mut BTreeMap<u16, Vec<Bind>> {
        match transport {
            Transport::Tcp => &mut self.tcp,
            Transport::Udp => &mut self.udp,
        }
    }
}

/// Whether binds at the same port at `a` and `b` overlap.
pub(super) fn overlap(a: Ipv4Addr, b: Ipv4Addr) -> bool {
    a == b || a.is_unspecified() || b.is_unspecified()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::{GuestBindTable, Transport};

    const PORT: u16 = 5000;
    const WILDCARD: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT);
    const LOOPBACK: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
    const OTHER_LOOPBACK: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), PORT);

    #[test]
    fn overlapping_binds_conflict_unless_both_share_and_neither_listens() {
        for (first, second) in [
            (WILDCARD, WILDCARD),
            (WILDCARD, LOOPBACK),
            (LOOPBACK, WILDCARD),
            (LOOPBACK, LOOPBACK),
        ] {
            let mut binds = GuestBindTable::new();
            let id = binds.insert(Transport::Tcp, first, true);
            assert!(!binds.admits(Transport::Tcp, second, false, None));
            assert!(binds.admits(Transport::Tcp, second, true, None));
            binds.get_mut(id).reuse_address = false;
            assert!(!binds.admits(Transport::Tcp, second, true, None));
            binds.get_mut(id).reuse_address = true;
            binds.get_mut(id).listening = true;
            assert!(!binds.admits(Transport::Tcp, second, true, None));
        }
    }

    #[test]
    fn binds_at_other_exact_addresses_ports_or_transports_do_not_conflict() {
        let mut binds = GuestBindTable::new();
        let id = binds.insert(Transport::Tcp, LOOPBACK, false);
        binds.get_mut(id).listening = true;
        assert!(binds.admits(Transport::Tcp, OTHER_LOOPBACK, false, None));
        let other_port = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT + 1);
        assert!(binds.admits(Transport::Tcp, other_port, false, None));
        assert!(binds.admits(Transport::Udp, LOOPBACK, false, None));
    }

    /// A socket that listens conflicts with no socket for its own bind, but does with another
    /// socket that listens or does not share.
    #[test]
    fn a_listen_conflicts_with_other_binds_only() {
        let mut binds = GuestBindTable::new();
        let listener = binds.insert(Transport::Tcp, WILDCARD, true);
        let sharing = binds.insert(Transport::Tcp, LOOPBACK, true);
        assert!(binds.admits_listen(listener));
        binds.get_mut(listener).listening = true;
        assert!(!binds.admits_listen(sharing));

        binds.remove(listener);
        assert!(binds.admits_listen(sharing));
        binds.insert(Transport::Tcp, OTHER_LOOPBACK, false);
        assert!(binds.admits_listen(sharing));
        binds.insert(Transport::Tcp, WILDCARD, false);
        assert!(!binds.admits_listen(sharing));
    }

    #[test]
    fn a_removed_bind_conflicts_with_nothing() {
        let mut binds = GuestBindTable::new();
        let first = binds.insert(Transport::Udp, WILDCARD, false);
        let second = binds.insert(Transport::Udp, LOOPBACK, false);
        binds.remove(first);
        assert!(!binds.admits(Transport::Udp, WILDCARD, false, None));
        binds.get_mut(second).ip = Ipv4Addr::new(127, 0, 0, 3);
        assert!(binds.admits(Transport::Udp, LOOPBACK, false, None));
        binds.remove(second);
        assert!(binds.admits(Transport::Udp, WILDCARD, false, None));
    }

    /// Runs random binds, listens, `SO_REUSEADDR` changes, and closes on Linux's own sockets, in a
    /// network namespace where no other program takes the port, and checks that the rules admit
    /// exactly what Linux does. `SO_REUSEADDR` only turns on after a TCP bind: Linux still lets a
    /// sharing bind take a port if every socket there shared it when it bound, even after one
    /// stopped sharing it.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_rules_admit_what_linux_does() {
        use crate::socket::tests::{in_network_namespace_at, ip};

        in_network_namespace_at(
            "socket::host::guest_bind_table::tests::the_rules_admit_what_linux_does",
            || {
                ip("link set lo up");
                check_the_rules_against_linux();
            },
        );
    }

    #[cfg(target_os = "linux")]
    fn check_the_rules_against_linux() {
        use crate::socket::host::{Errno, HostErrno, HostSocket as _, LISTEN_BACKLOG, Socket};

        const IPS: [Ipv4Addr; 3] = [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(127, 0, 0, 2),
        ];
        const STEPS: usize = 3000;
        const MAX_SOCKETS: usize = 4;

        // xorshift64*, enough to vary the steps reproducibly.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |bound: usize| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let value = state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32;
            usize::try_from(value).unwrap() % bound
        };
        for transport in [Transport::Tcp, Transport::Udp] {
            let open = || match transport {
                Transport::Tcp => Socket::tcp(),
                Transport::Udp => Socket::udp(),
            };
            let probe = open().unwrap();
            probe
                .bind_as_guest(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), false)
                .unwrap();
            let port = probe.local_address().unwrap().port();
            drop(probe);
            let mut binds = GuestBindTable::new();
            let mut sockets = Vec::new();
            for step in 0..STEPS {
                let context = format!("{transport:?} step {step}");
                match random(4) {
                    0 | 1 if sockets.len() < MAX_SOCKETS => {
                        let address = SocketAddrV4::new(IPS[random(IPS.len())], port);
                        let reuse_address = random(2) == 0;
                        let socket = open().unwrap();
                        let admitted = binds.admits(transport, address, reuse_address, None);
                        match socket.bind_as_guest(address, reuse_address) {
                            Ok(()) => {
                                assert!(admitted, "{context}: {address} {reuse_address}");
                                let id = binds.insert(transport, address, reuse_address);
                                sockets.push((socket, id));
                            }
                            Err(error) => {
                                assert_eq!(error, <Errno as HostErrno>::ADDRINUSE, "{context}");
                                assert!(!admitted, "{context}: {address} {reuse_address}");
                            }
                        }
                    }
                    2 if !sockets.is_empty() => {
                        let (socket, id) = &sockets[random(sockets.len())];
                        let id = *id;
                        let bind = binds.get(id);
                        let turn_on = !bind.reuse_address;
                        if transport == Transport::Tcp && !bind.listening && random(2) == 0 {
                            let admitted = binds.admits_listen(id);
                            match socket.listen(LISTEN_BACKLOG) {
                                Ok(()) => {
                                    assert!(admitted, "{context}: listen at {}", bind.ip);
                                    binds.get_mut(id).listening = true;
                                }
                                Err(error) => {
                                    assert_eq!(error, <Errno as HostErrno>::ADDRINUSE, "{context}");
                                    assert!(!admitted, "{context}: listen at {}", bind.ip);
                                }
                            }
                        } else if transport == Transport::Udp || turn_on {
                            socket.set_reuse_address(turn_on).unwrap();
                            binds.get_mut(id).reuse_address = turn_on;
                        }
                    }
                    _ if !sockets.is_empty() => {
                        let (socket, id) = sockets.swap_remove(random(sockets.len()));
                        drop(socket);
                        binds.remove(id);
                    }
                    _ => {}
                }
            }
        }
    }
}
