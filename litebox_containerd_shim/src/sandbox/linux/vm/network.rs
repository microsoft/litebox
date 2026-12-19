// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Redirect Ethernet frames without moving or reconfiguring the pod interface.
//! CNI DEL removes the interface and any ingress qdisc left by a daemon crash.

mod tc;

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd as _};
use std::process::{Command, Stdio};
use std::time::Duration;

use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
use serde::Deserialize;

const TAP: &str = "lbxtap";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
struct Interface {
    ifindex: u32,
    ifname: String,
    link_type: String,
    address: String,
    mtu: u32,
    addr_info: Vec<Address>,
}

#[derive(Deserialize)]
struct Address {
    local: std::net::IpAddr,
    prefixlen: u8,
    scope: String,
}

#[derive(Deserialize)]
struct Route {
    dst: String,
    dev: String,
    gateway: Option<Ipv4Addr>,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    metrics: Vec<Metrics>,
}

#[derive(Deserialize)]
struct Metrics {
    mtu: Option<u32>,
}

#[derive(Deserialize)]
struct Neighbor {
    dst: Ipv4Addr,
    lladdr: Option<String>,
    #[serde(default)]
    state: Vec<String>,
}

fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    // A full pipe could block `ip` while we wait for it to exit.
    let output =
        || rustix::fs::memfd_create("iproute2", rustix::fs::MemfdFlags::CLOEXEC).map(File::from);
    let mut stdout = output()?;
    let mut stderr = output()?;
    let mut child = Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .spawn()
        .map_err(|error| io::Error::new(error.kind(), format!("cannot run ip: {error}")))?;
    let Some(status) = crate::wait_or_kill(&mut child, Some(COMMAND_TIMEOUT))? else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("ip {} timed out", args.join(" ")),
        ));
    };
    let mut bytes = Vec::new();
    if !status.success() {
        stderr.rewind()?;
        stderr.take(4096).read_to_end(&mut bytes)?;
        return Err(io::Error::other(format!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&bytes).trim()
        )));
    }
    stdout.rewind()?;
    stdout.read_to_end(&mut bytes)?;
    Ok(bytes)
}

struct TapIndex(u32);

fn create_tap(mtu: u32) -> io::Result<(File, TapIndex)> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, netdevice, socket_with};

    let file = File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // Never attach to an existing device. Without TUNSETPERSIST the last close removes the
    // TAP, including its qdisc, even if the VMM or its guardian dies.
    let flags = libc::IFF_TAP
        | libc::IFF_NO_PI
        | libc::IFF_VNET_HDR
        | libc::IFF_MULTI_QUEUE
        | libc::IFF_TUN_EXCL;
    let mut request = libc::ifreq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_ifru: libc::__c_anonymous_ifr_ifru {
            ifru_flags: u16::try_from(flags).expect("16-bit flags").cast_signed(),
        },
    };
    for (out, byte) in request.ifr_name.iter_mut().zip(TAP.bytes()) {
        *out = byte as libc::c_char;
    }
    // SAFETY: TUNSETIFF reads the terminated name and flags and can write back the name.
    // The open tun descriptor and writable ifreq both live through the call.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    ip(&["link", "set", "dev", TAP, "mtu", &mtu.to_string(), "up"])?;
    let socket = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    Ok((file, TapIndex(netdevice::name_to_index(socket, TAP)?)))
}

/// Keeps the pod's ingress redirect and nonpersistent TAP alive for the VM.
pub struct Attachment {
    _redirect: tc::Redirect,
    pub tap: File,
    /// The pod interface's MAC for virtio-net, not the TAP's own MAC.
    pub mac: String,
    pub mtu: u32,
    /// Boot payload: `ipv4 ADDRESS/PREFIX GATEWAY [mac=GATEWAY_MAC] [mtu=ROUTE_MTU]`.
    pub network: String,
}

fn valid_mac(mac: &str) -> bool {
    let mut parts = mac.split(':');
    let mut bytes = [0; 6];
    for byte in &mut bytes {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        *byte = u8::from_str_radix(part, 16).expect("two hex digits");
    }
    parts.next().is_none() && bytes[0] & 1 == 0 && bytes != [0; 6]
}

impl Attachment {
    pub fn new(namespace: &File) -> io::Result<Self> {
        // Only the short-lived worker may change network namespaces, not an RPC thread.
        let attach = || {
            move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::Network))?;
            let routes: Vec<Route> = serde_json::from_slice(&ip(&["-j", "-4", "route", "show"])?)?;
            let default = routes
                .iter()
                .find(|r| r.dst == "default")
                .ok_or_else(|| io::Error::other("missing IPv4 default route"))?;
            let links: Vec<Interface> =
                serde_json::from_slice(&ip(&["-j", "address", "show", "dev", &default.dev])?)?;
            let [link] = links.as_slice() else {
                return Err(io::Error::other("missing pod interface"));
            };
            if link.link_type != "ether" || !valid_mac(&link.address) {
                return Err(io::Error::other("expected an Ethernet interface"));
            }
            let mut network = configuration(link, default, &routes)?;
            let neighbors: Vec<Neighbor> = serde_json::from_slice(&ip(&[
                "-j",
                "-4",
                "neigh",
                "show",
                "dev",
                &link.ifname,
                "nud",
                "permanent",
                "nud",
                "noarp",
            ])?)?;
            // iproute2 exempts externally learned neighbors from the `nud` filter.
            if let Some(peer) = neighbors.iter().find(|n| {
                Some(n.dst) == default.gateway
                    && n.state
                        .iter()
                        .any(|state| matches!(state.as_str(), "PERMANENT" | "NOARP"))
            }) {
                let mac = peer
                    .lladdr
                    .as_deref()
                    .filter(|mac| valid_mac(mac))
                    .ok_or_else(|| {
                        io::Error::other("static gateway neighbor needs a unicast MAC address")
                    })?;
                write!(network, " mac={mac}").expect("writing a String");
            }
            // The VM has one transmit MTU, but the TAP must receive full link frames.
            let mtu = routes
                .iter()
                .flat_map(|r| &r.metrics)
                .filter_map(|m| m.mtu)
                .fold(link.mtu, u32::min);
            if mtu < 68 || link.mtu > u32::from(u16::MAX) {
                return Err(io::Error::other("unsupported IPv4 MTU"));
            }
            if mtu < link.mtu {
                write!(network, " mtu={mtu}").expect("writing a String");
            }
            network.push('\n');
            let (tap, tap_index) = create_tap(link.mtu)?;
            Ok(Self {
                _redirect: tc::Redirect::new(link.ifindex, tap_index)?,
                mac: link.address.clone(),
                mtu: link.mtu,
                tap,
                network,
            })
        };
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, attach)?
                .join()
                .map_err(|_| io::Error::other("network setup thread panicked"))?
        })
    }
}

/// The address prefix does not imply a connected route: a pod may reach even neighbors in
/// the same prefix through its gateway. Without that route the guest has only a /32.
/// A gateway route that overrides part of the connected subnet cannot be represented:
/// smoltcp always resolves destinations in that subnet directly.
fn configuration(link: &Interface, default: &Route, routes: &[Route]) -> io::Result<String> {
    let mut addresses = link.addr_info.iter().filter_map(|a| match a.local {
        std::net::IpAddr::V4(ip) if a.scope == "global" => Some((ip, a.prefixlen)),
        _ => None,
    });
    let (Some((ip, prefix)), None) = (addresses.next(), addresses.next()) else {
        return Err(io::Error::other("expected one global IPv4 pod address"));
    };
    if !(1..=32).contains(&prefix) {
        return Err(io::Error::other("unsupported pod network prefix"));
    }
    let gateway = default
        .gateway
        .ok_or_else(|| io::Error::other("missing IPv4 default gateway"))?;
    let mask = u32::MAX << (32 - prefix);
    let subnet = ip.to_bits() & mask;
    let connected = format!("{}/{prefix}", Ipv4Addr::from_bits(subnet));
    let peer = gateway.to_string();
    let mut subnet_route = false;
    let mut gateway_route = default.flags.iter().any(|f| f == "onlink");
    for route in routes {
        if route.dev != link.ifname {
            return Err(io::Error::other("expected a single IPv4 interface"));
        }
        match route.gateway {
            Some(via) if via == gateway => (),
            None if route.dst == connected => subnet_route = true,
            None if route.dst == peer => gateway_route = true,
            _ => {
                return Err(io::Error::other(format!(
                    "unsupported IPv4 route to {}",
                    route.dst
                )));
            }
        }
    }
    let prefix = if subnet_route && gateway.to_bits() & mask == subnet {
        for route in routes
            .iter()
            .filter(|r| r.gateway.is_some() && r.dst != "default")
        {
            let (dst, length) = route.dst.split_once('/').unwrap_or((&route.dst, "32"));
            let unsupported =
                || io::Error::other(format!("unsupported IPv4 route to {}", route.dst));
            let dst: Ipv4Addr = dst.parse().map_err(|_| unsupported())?;
            let length: u8 = length.parse().map_err(|_| unsupported())?;
            if length >= prefix && dst.to_bits() & mask == subnet {
                return Err(unsupported());
            }
        }
        prefix
    } else if !subnet_route && gateway_route {
        32
    } else {
        return Err(io::Error::other("expected one on-link IPv4 gateway"));
    };
    if ip == gateway
        || [ip, gateway].into_iter().any(|addr| {
            matches!(addr.octets()[0], 0 | 127 | 224..=255)
                || (prefix < 31 && [subnet, subnet | !mask].contains(&addr.to_bits()))
        })
    {
        return Err(io::Error::other("invalid IPv4 address or gateway"));
    }
    Ok(format!("ipv4 {ip}/{prefix} {gateway}"))
}
