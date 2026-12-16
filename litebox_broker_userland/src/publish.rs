// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Published ports: rules that a guest listener's or UDP socket's host port follows.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::str::FromStr;

use litebox_broker_core::Ipv4Cidr;
use litebox_broker_protocol::socket::Ipv4Address;

/// What the broker publishes to the host, and to which clients. With host addressing, the broker
/// publishes nothing, and only `tcp_sources`, `udp_sources` and `inbound_interception` apply, as
/// [`UserlandSocketProvider::with_addressing`](crate::socket::UserlandSocketProvider::with_addressing)
/// describes.
#[derive(Clone, Debug, Default)]
pub struct Publishing {
    /// Published ports.
    pub rules: Vec<Publish>,
    /// Where other guest servers are mirrored, at their own ports, while they serve them.
    pub listener_ip: Option<Ipv4Addr>,
    /// The networks whose clients published and mirrored TCP ports admit, as the guest sees them.
    /// With host addressing, the networks whose clients the guest's TCP listeners admit, by the
    /// clients' own addresses.
    pub tcp_sources: Vec<Ipv4Cidr>,
    /// The networks whose senders published and mirrored UDP ports admit, as the guest sees them.
    /// With host addressing, the networks whose host senders the guest's UDP sockets admit, by the
    /// senders' own addresses.
    pub udp_sources: Vec<Ipv4Cidr>,
    pub inbound_interception: Option<InboundInterception>,
}

/// Diverts host clients of the guest's TCP listeners to a sidecar proxy, as a service mesh's
/// `iptables` rules do, while the proxy listens: the first listener on `port` at an address other
/// than loopback, until it closes. Listeners at loopback, on `port`, or on `excluded_ports` keep
/// theirs. The proxy's accepted connection has `port` as its local port, and the original one as
/// `SO_ORIGINAL_DST`; unlike on Linux, it holds the application listener's host port, not the
/// proxy's, and takes that listener's `SO_REUSEADDR`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InboundInterception {
    pub port: u16,
    pub excluded_ports: Vec<u16>,
}

impl InboundInterception {
    #[cfg(target_os = "linux")]
    pub(crate) fn diverts(&self, local: SocketAddrV4) -> bool {
        !local.ip().is_loopback()
            && local.port() != self.port
            && !self.excluded_ports.contains(&local.port())
    }

    pub(crate) fn is_proxy(&self, local: SocketAddrV4) -> bool {
        !local.ip().is_loopback() && local.port() == self.port
    }
}

/// Parses a canonical IPv4 CIDR, `NETWORK/PREFIX_LENGTH`.
///
/// # Errors
///
/// Fails if `value` is not one.
pub fn parse_ipv4_cidr(value: &str) -> Result<Ipv4Cidr, String> {
    let (network, prefix_length) = value
        .split_once('/')
        .ok_or_else(|| "expected an IPv4 CIDR prefix".to_owned())?;
    let network = network
        .parse::<Ipv4Addr>()
        .map_err(|error| format!("invalid IPv4 network: {error}"))?;
    let prefix_length = prefix_length
        .parse::<u8>()
        .map_err(|error| format!("invalid IPv4 prefix length: {error}"))?;
    Ipv4Cidr::new(Ipv4Address(network.octets()), prefix_length).ok_or_else(|| {
        "IPv4 CIDR must have a valid prefix and canonical network address".to_owned()
    })
}

/// A published port, `[HOST_IP:]HOST_PORT:GUEST_PORT[/tcp|/udp]`; the host IP is `0.0.0.0` and
/// the protocol TCP by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Publish {
    pub(crate) host: SocketAddrV4,
    pub(crate) guest_port: u16,
    pub(crate) protocol: Protocol,
}

/// The transport a rule publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Protocol {
    Tcp,
    Udp,
}

impl fmt::Display for Publish {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.host, self.guest_port)?;
        if self.protocol == Protocol::Udp {
            formatter.write_str("/udp")?;
        }
        Ok(())
    }
}

impl FromStr for Publish {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (value, protocol) = match value.rsplit_once('/') {
            None => (value, Protocol::Tcp),
            Some((value, "tcp")) => (value, Protocol::Tcp),
            Some((value, "udp")) => (value, Protocol::Udp),
            Some(_) => return Err("unknown protocol"),
        };
        let (host, guest) = value.rsplit_once(':').ok_or("no guest port")?;
        let (ip, host_port) = host.rsplit_once(':').unwrap_or(("0.0.0.0", host));
        let port = |port: &str| port.parse().ok().filter(|port| *port != 0);
        let ip = ip.parse().map_err(|_| "invalid host IPv4 address")?;
        Ok(Self {
            host: SocketAddrV4::new(ip, port(host_port).ok_or("invalid host port")?),
            guest_port: port(guest).ok_or("invalid guest port")?,
            protocol,
        })
    }
}

/// Returns a rule of `published` whose host endpoint overlaps an earlier one's of its protocol
/// (the same port, at the same or the unspecified IP), or whose guest port such a one names.
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
pub(crate) fn duplicate(published: &[Publish]) -> Option<Publish> {
    published.iter().enumerate().find_map(|(index, p)| {
        let mut earlier = published[..index].iter();
        earlier
            .any(|q| {
                let any = |rule: &Publish| rule.host.ip().is_unspecified();
                let ip = q.host.ip() == p.host.ip() || any(q) || any(p);
                let host = ip && q.host.port() == p.host.port();
                q.protocol == p.protocol && (host || q.guest_port == p.guest_port)
            })
            .then_some(*p)
    })
}
