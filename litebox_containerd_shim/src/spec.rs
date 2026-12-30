// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The parts of an OCI spec that the shim applies, and the few it refuses (see [`plan`]). The
//! Linux broker inherits the guardian's network namespace and cgroup. Other isolation settings
//! (other namespaces, seccomp, AppArmor, SELinux, capabilities, rlimits, the umask) are
//! ignored, and so, until LiteBox supports them, are the user and a read-only root.

#[cfg(target_os = "linux")]
pub mod cgroup;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use litebox_guest_service_protocol::guest_service::Process;
use oci_spec::runtime::{LinuxNamespaceType, Spec};

use crate::{Result, invalid, unsupported};

/// Mount types that are dropped: `devpts`, which the broker serves in its `/dev`, and those LiteBox
/// does not have yet (a dropped `tmpfs` leaves the image's content, in the root's in-memory layer).
// TODO: mount `tmpfs`, `proc`, `sysfs`, `mqueue` and cgroups once LiteBox has them.
const IGNORED_MOUNTS: [&str; 7] = [
    "proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup", "cgroup2",
];

/// Guest paths that the broker serves itself (`/dev`) or LiteBox does not have.
pub const SERVED_PATHS: [&str; 3] = ["/dev", "/proc", "/sys"];

const EGRESS_TCP: &str = "io.litebox.egress.tcp";
const EGRESS_UDP: &str = "io.litebox.egress.udp";
const INGRESS_TCP: &str = "io.litebox.ingress.tcp";
const INGRESS_UDP: &str = "io.litebox.ingress.udp";
/// `[HOST_IP:]HOST_PORT:GUEST_PORT,...`: TCP ports of the broker's network namespace that the
/// broker holds and serves while a guest listens on the guest port at the guest's address
/// (10.0.2.15) or every address. They are refused in a network namespace of the container's own,
/// where guests bind its ports directly.
const PUBLISH_TCP: &str = "io.litebox.publish.tcp";
/// The same for guest UDP ports, served while a guest socket is explicitly bound to one at the
/// guest's address or every address.
const PUBLISH_UDP: &str = "io.litebox.publish.udp";

/// Outbound and inbound TCP proxy ports and a comma-separated list of inbound destination
/// ports to bypass. In CRI pods, the sandbox annotations apply to every container.
const INTERCEPT_OUTBOUND: &str = "io.litebox.intercept.outbound";
const INTERCEPT_INBOUND: &str = "io.litebox.intercept.inbound";
const INTERCEPT_INBOUND_EXCLUDE: &str = "io.litebox.intercept.inbound.exclude";

/// The CRI pod whose containers share the daemon and broker of its sandbox, the pause container
/// that holds the pod, whose ID it is.
const SANDBOX_ID: &str = "io.kubernetes.cri.sandbox-id";

/// The ID of the CRI pod of `spec`'s container, if any.
pub fn sandbox_id(spec: &Spec) -> Option<&str> {
    spec.annotations()
        .as_ref()?
        .get(SANDBOX_ID)
        .map(String::as_str)
}

#[cfg(windows)]
pub fn load(path: impl AsRef<Path>) -> oci_spec::Result<Spec> {
    Spec::load(path)
}

#[cfg(target_os = "linux")]
pub fn load(path: impl AsRef<Path>) -> oci_spec::Result<Spec> {
    let mut spec: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    // oci-spec defaults an absent pids.limit to zero, which forbids forks.
    if let Some(pids) = spec.pointer_mut("/linux/resources/pids")
        && pids.is_object()
        && pids.get("limit").is_none()
    {
        *pids = serde_json::Value::Null;
    }
    Ok(serde_json::from_value(spec)?)
}

/// What the shim applies of a spec.
#[derive(Debug)]
pub struct Plan {
    /// Relative to the bundle unless absolute.
    pub root: PathBuf,
    pub process: Process,
    /// The user, which selects only `HOME` for now: every guest process runs as guest root until
    /// LiteBox supports `setuid` (see `GUEST_ID`).
    pub uid: u32,
    pub binds: Vec<Bind>,
    pub egress: Egress,
    pub ingress: Ingress,
    /// Host ports that serve guest ports.
    pub publish: Vec<Publish>,
    pub interception: Interception,
    pub network: Network,
    /// The spec's `net.*` sysctls, as paths under `/proc/sys`, for a network namespace of the
    /// container's own.
    #[cfg_attr(
        all(windows, not(test)),
        expect(
            dead_code,
            reason = "Windows refuses Linux network namespaces, and sysctls in an HCN one"
        )
    )]
    pub sysctl: Vec<(String, String)>,
    #[cfg(target_os = "linux")]
    pub resources: Resources,
    /// Set only for the container that starts the broker, never for a pod's applications.
    #[cfg(target_os = "linux")]
    pub cgroup: Option<cgroup::Cgroup>,
    /// The Windows root that runs the broker: layer folders, the parents topmost first, then the
    /// scratch. containerd's root mounts replace the spec's `windows.layerFolders`.
    #[cfg(windows)]
    pub layers: Vec<PathBuf>,
}

/// How the guest uses the container's network namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetworkMode {
    /// A private guest network with its own addresses and ports.
    Isolated,
    /// Native sockets sharing the namespace's addresses and ports.
    Host,
    /// The pod interface, but not the namespace's loopback or host sockets.
    #[cfg(target_os = "linux")]
    Direct,
}

/// The broker's network namespace, where it opens the guests' host sockets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    /// The daemon's: the spec has no network namespace. A Windows container then has no network.
    Daemon,
    /// The one at this path (CRI's pods, which CRI configured).
    Join(PathBuf),
    /// A new one, its loopback up, as runc creates it, for hooks to set up through the broker's
    /// pid.
    New,
    /// The HCN namespace `windows.network.networkNamespace` (CRI's pods, `ctr run --cni`'s): the
    /// container's own unless it is the host's default.
    #[cfg(windows)]
    Hcn(Guid),
}

/// A GUID, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` as text, in braces or not.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid(pub u128);

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseGuidError;

#[cfg(windows)]
impl std::fmt::Display for ParseGuidError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("not a GUID")
    }
}

#[cfg(windows)]
impl std::error::Error for ParseGuidError {}

#[cfg(windows)]
impl FromStr for Guid {
    type Err = ParseGuidError;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let bare = (text
            .strip_prefix('{')
            .and_then(|text| text.strip_suffix('}')))
        .unwrap_or(text);
        let shaped = bare.len() == 36
            && bare.char_indices().all(|(at, digit)| {
                if [8, 13, 18, 23].contains(&at) {
                    digit == '-'
                } else {
                    digit.is_ascii_hexdigit()
                }
            });
        if !shaped {
            return Err(ParseGuidError);
        }
        let digits: String = bare.chars().filter(|digit| *digit != '-').collect();
        u128::from_str_radix(&digits, 16)
            .map(Self)
            .map_err(|_| ParseGuidError)
    }
}

#[cfg(windows)]
impl std::fmt::Display for Guid {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = self.0;
        write!(
            formatter,
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            value >> 96,
            (value >> 80) & 0xffff,
            (value >> 64) & 0xffff,
            (value >> 48) & 0xffff,
            value & 0xffff_ffff_ffff
        )
    }
}

/// A bind mount: a file is copied into the root archive, a directory is served by the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub source: PathBuf,
    /// Absolute, normalized, never `/`.
    pub destination: String,
    pub read_only: bool,
}

/// What the guests may reach outside the broker, as the broker's `CIDR:PORT[-PORT]` lists:
/// `--allow-tcp-destination` and `--allow-udp-destination` (or the VM payload's `policy`). An
/// allowed range reaches what the broker's network namespace ([`Network`]) reaches, by the
/// addresses guests see. Userland guests in their own network namespace use its addresses
/// directly. VMs attached to a CRI pod's CNI interface use the pod's IPv4 address and routes.
/// Their loopback stays inside the VM; `10.0.2.1` has no special meaning.
///
/// On a private network, `10.0.2.1` reaches the broker's network namespace's loopback. Of
/// `10.0.2.0/24`, QEMU's NAT reaches only this gateway and the DNS forwarder `10.0.2.3`.
/// Cloud Hypervisor's passt forwards the other addresses normally but drops UDP to port 67
/// (DHCP) regardless of destination.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Egress {
    pub tcp: Vec<Destination>,
    pub udp: Vec<Destination>,
}

/// The source networks from which guest servers accept clients outside the broker, by the
/// addresses guests see (see [`Egress`]), as the broker's `--allow-tcp-source` and
/// `--allow-udp-source`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ingress {
    pub tcp: Vec<Cidr>,
    pub udp: Vec<Cidr>,
}

/// CPU and memory settings for VM sizing and host CPU enforcement.
#[cfg(target_os = "linux")]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Resources {
    /// Positive memory limit in bytes, before adding the payload and guest kernel overhead.
    pub memory: Option<u64>,
    /// Host `cpu.max` after applying the pod annotations and `unified` overrides.
    pub cpu_max: Option<String>,
    /// Requested vCPUs: quota divided by period, rounded up. None for unset or unlimited quota.
    pub cpus: Option<u32>,
}

/// A canonical IPv4 network, `NETWORK/PREFIX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

impl FromStr for Cidr {
    type Err = &'static str;

    /// Parses as the broker does: no host bits may be set.
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let (network, prefix) = value.split_once('/').ok_or("no `/` before the prefix")?;
        let network: Ipv4Addr = network.parse().map_err(|_| "invalid network")?;
        let prefix: u8 = prefix
            .parse()
            .ok()
            .filter(|prefix| *prefix <= 32)
            .ok_or("invalid prefix")?;
        if u32::from(network) & !u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0) != 0 {
            return Err("the network has host bits set");
        }
        Ok(Self { network, prefix })
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Destination {
    cidr: Cidr,
    ports: (u16, u16),
}

impl FromStr for Destination {
    type Err = &'static str;

    /// Parses as the broker does: a [`Cidr`], and an ordered range of nonzero ports.
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let (cidr, ports) = value.rsplit_once(':').ok_or("no `:` before the ports")?;
        let cidr = cidr.parse()?;
        let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
        let port = |port: &str| port.parse::<u16>().map_err(|_| "invalid port");
        let ports = (port(first)?, port(last)?);
        if ports.0 == 0 || ports.0 > ports.1 {
            return Err("the port range must be ordered and exclude 0");
        }
        Ok(Self { cidr, ports })
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.cidr, self.ports.0)?;
        if self.ports.1 != self.ports.0 {
            write!(f, "-{}", self.ports.1)?;
        }
        Ok(())
    }
}

/// A host port published to a guest port, as the broker's `--publish`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publish {
    pub host: SocketAddrV4,
    pub guest_port: u16,
    pub protocol: Protocol,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

impl Publish {
    /// Parses `[HOST_IP:]HOST_PORT:GUEST_PORT` as the broker does: the host IP is `0.0.0.0` by
    /// default, and ports are not 0.
    fn parse(value: &str, protocol: Protocol) -> std::result::Result<Self, &'static str> {
        let (host, guest) = value
            .rsplit_once(':')
            .ok_or("no `:` before the guest port")?;
        let (ip, host_port) = host.rsplit_once(':').unwrap_or(("0.0.0.0", host));
        let port = |port: &str| port.parse().ok().filter(|port| *port != 0);
        Ok(Self {
            host: SocketAddrV4::new(
                ip.parse().map_err(|_| "invalid host IP")?,
                port(host_port).ok_or("invalid host port")?,
            ),
            guest_port: port(guest).ok_or("invalid guest port")?,
            protocol,
        })
    }
}

impl std::fmt::Display for Publish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.guest_port)?;
        f.write_str(match self.protocol {
            Protocol::Tcp => "",
            Protocol::Udp => "/udp",
        })
    }
}

/// The comma-separated `form`s of the annotation `key`.
fn entries<T>(
    annotations: &HashMap<String, String>,
    key: &str,
    form: &str,
    parse: impl Fn(&str) -> std::result::Result<T, &'static str>,
) -> Result<Vec<T>> {
    let Some(value) = annotations.get(key).filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    value
        .split(',')
        .enumerate()
        .map(|(index, entry)| {
            parse(entry).map_err(|reason| {
                invalid(format!(
                    "annotation {key}: entry {index} is not {form} ({reason})"
                ))
            })
        })
        .collect()
}

/// The egress that the annotations grant; unknown `io.litebox.*` annotations are refused.
fn egress(annotations: &HashMap<String, String>) -> Result<Egress> {
    if let Some(key) = annotations.keys().find(|key| {
        key.get(..11)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("io.litebox."))
            && !matches!(
                key.as_str(),
                EGRESS_TCP
                    | EGRESS_UDP
                    | INGRESS_TCP
                    | INGRESS_UDP
                    | PUBLISH_TCP
                    | PUBLISH_UDP
                    | INTERCEPT_OUTBOUND
                    | INTERCEPT_INBOUND
                    | INTERCEPT_INBOUND_EXCLUDE
            )
    }) {
        return Err(invalid(format!("unknown annotation {key:?}")));
    }
    Ok(Egress {
        tcp: entries(annotations, EGRESS_TCP, "CIDR:PORT[-PORT]", str::parse)?,
        udp: entries(annotations, EGRESS_UDP, "CIDR:PORT[-PORT]", str::parse)?,
    })
}

/// The ingress that the annotations [`INGRESS_TCP`] and [`INGRESS_UDP`] grant.
fn ingress(annotations: &HashMap<String, String>) -> Result<Ingress> {
    Ok(Ingress {
        tcp: entries(annotations, INGRESS_TCP, "CIDR", str::parse)?,
        udp: entries(annotations, INGRESS_UDP, "CIDR", str::parse)?,
    })
}

/// The ports that the annotations [`PUBLISH_TCP`] and [`PUBLISH_UDP`] publish. As the broker, it
/// refuses an entry whose host endpoint overlaps an earlier one's (the same port, at the same or
/// the unspecified IP), or whose guest port an earlier one names.
fn published(annotations: &HashMap<String, String>) -> Result<Vec<Publish>> {
    let mut published = Vec::new();
    for (key, protocol) in [(PUBLISH_TCP, Protocol::Tcp), (PUBLISH_UDP, Protocol::Udp)] {
        let form = "[HOST_IP:]HOST_PORT:GUEST_PORT";
        let publish = entries(annotations, key, form, |entry| {
            Publish::parse(entry, protocol)
        })?;
        if let Some((index, _)) = publish.iter().enumerate().find(|(index, p)| {
            (publish[..*index].iter()).any(|q| {
                let any = q.host.ip().is_unspecified() || p.host.ip().is_unspecified();
                let ip = any || q.host.ip() == p.host.ip();
                (ip && q.host.port() == p.host.port()) || q.guest_port == p.guest_port
            })
        }) {
            return Err(invalid(format!(
                "annotation {key}: entry {index} overlaps an earlier host endpoint or guest port"
            )));
        }
        published.extend(publish);
    }
    Ok(published)
}

/// The `io.litebox.intercept.*` annotations.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Interception {
    pub outbound: Option<u16>,
    pub inbound: Option<u16>,
    pub inbound_excluded: Vec<u16>,
}

fn intercepted(annotations: &HashMap<String, String>) -> Result<Interception> {
    let port = |port: &str| match port.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err("not a nonzero port"),
    };
    let one = |key| match entries(annotations, key, "PORT", port)?[..] {
        [] => Ok(None),
        [port] => Ok(Some(port)),
        _ => Err(invalid(format!(
            "annotation {key} names more than one port"
        ))),
    };
    let interception = Interception {
        outbound: one(INTERCEPT_OUTBOUND)?,
        inbound: one(INTERCEPT_INBOUND)?,
        inbound_excluded: entries(annotations, INTERCEPT_INBOUND_EXCLUDE, "PORT", port)?,
    };
    if interception.inbound.is_none() && !interception.inbound_excluded.is_empty() {
        return Err(invalid(format!(
            "annotation {INTERCEPT_INBOUND_EXCLUDE} needs {INTERCEPT_INBOUND}"
        )));
    }
    Ok(interception)
}

/// Linux's CFS period, in microseconds, where a spec's quota has none.
#[cfg(target_os = "linux")]
const DEFAULT_CPU_PERIOD: u64 = 100_000;

/// A CRI pod's totals, which containerd gives its sandbox's spec: the VM runs the whole pod.
#[cfg(target_os = "linux")]
const SANDBOX_MEMORY: &str = "io.kubernetes.cri.sandbox-memory";
#[cfg(target_os = "linux")]
const SANDBOX_CPU_QUOTA: &str = "io.kubernetes.cri.sandbox-cpu-quota";
#[cfg(target_os = "linux")]
const SANDBOX_CPU_PERIOD: &str = "io.kubernetes.cri.sandbox-cpu-period";

/// Pod totals replace the pause container's limits. A unified CPU override applies last.
#[cfg(target_os = "linux")]
fn resources(spec: &Spec) -> Result<Resources> {
    let annotation = |key| spec.annotations().as_ref()?.get(key)?.parse::<i64>().ok();
    let limits = spec
        .linux()
        .as_ref()
        .and_then(|linux| linux.resources().as_ref());
    let memory = annotation(SANDBOX_MEMORY)
        .or_else(|| limits?.memory().as_ref()?.limit())
        .and_then(|limit| u64::try_from(limit).ok())
        .filter(|limit| *limit > 0);
    let cpu = limits.and_then(|limits| limits.cpu().as_ref());
    let mut quota = annotation(SANDBOX_CPU_QUOTA)
        .or_else(|| cpu?.quota())
        .filter(|q| *q != 0);
    let mut period = annotation(SANDBOX_CPU_PERIOD)
        .and_then(|p| u64::try_from(p).ok())
        .or_else(|| cpu?.period())
        .filter(|p| *p != 0);
    // A quota-only `cpu.max` write preserves the period.
    if let Some(value) = limits.and_then(|l| l.unified().as_ref()?.get("cpu.max")) {
        let bad = || invalid(format!("invalid cpu.max: {value:?}"));
        for line in value.lines() {
            let mut fields = line.split_whitespace();
            quota = Some(match fields.next().ok_or_else(bad)? {
                "max" => -1,
                q => q.parse::<i64>().ok().filter(|q| *q > 0).ok_or_else(bad)?,
            });
            if let Some(p) = fields.next() {
                period = Some(p.parse::<u64>().ok().filter(|p| *p > 0).ok_or_else(bad)?);
            }
            if fields.next().is_some() {
                return Err(bad());
            }
        }
        if value.is_empty() {
            return Err(bad());
        }
    }
    let specified = quota.is_some() || period.is_some();
    let period = period.unwrap_or(DEFAULT_CPU_PERIOD);
    let quota = quota.filter(|q| *q > 0).and_then(|q| u64::try_from(q).ok());
    let cpus = quota.map(|q| u32::try_from(q.div_ceil(period)).unwrap_or(u32::MAX));
    let cpu_max = specified.then(|| {
        let quota = quota.map_or_else(|| "max".into(), |q| q.to_string());
        format!("{quota} {period}")
    });
    Ok(Resources {
        memory,
        cpu_max,
        cpus,
    })
}

/// The process that the guest service runs for `process`, with a terminal if `terminal`; and
/// the user it asks for.
pub fn process(process: &oci_spec::runtime::Process, terminal: bool) -> Result<(Process, u32)> {
    let args = process.args().clone().unwrap_or_default();
    if args.first().is_none_or(String::is_empty) {
        return Err(invalid("process.args must name a program"));
    }
    let cwd = process
        .cwd()
        .to_str()
        .filter(|cwd| cwd.starts_with('/'))
        .ok_or_else(|| invalid("process.cwd must be an absolute path"))?;
    let size = process.console_size();
    let guest = Process {
        args,
        env: process.env().clone().unwrap_or_default(),
        cwd: cwd.to_owned(),
        terminal,
        rows: size.map_or(0, |size| u32::try_from(size.height()).unwrap_or(u32::MAX)),
        columns: size.map_or(0, |size| u32::try_from(size.width()).unwrap_or(u32::MAX)),
        ..Default::default()
    };
    // TODO: run processes as this user rather than as guest root (see `GUEST_ID`), once the broker
    // enforces guest credentials and the Linux shim's `setuid` changes them.
    Ok((guest, process.user().uid()))
}

/// `createContainer` and `startContainer` are refused because they require hooks to run inside
/// the container. An empty network namespace path requests a new namespace, as in runc.
pub fn plan(spec: &Spec) -> Result<Plan> {
    let process = spec
        .process()
        .as_ref()
        .ok_or_else(|| invalid("the spec has no process"))?;
    let root = spec
        .root()
        .as_ref()
        .ok_or_else(|| invalid("the spec has no root"))?;
    if let Some(hooks) = spec.hooks()
        && [hooks.create_container(), hooks.start_container()]
            .iter()
            .any(|hooks| hooks.as_ref().is_some_and(|hooks| !hooks.is_empty()))
    {
        return Err(unsupported(
            "createContainer and startContainer hooks are not supported",
        ));
    }
    #[cfg(windows)]
    crate::hooks::check(spec)?;
    let namespaces = spec
        .linux()
        .as_ref()
        .and_then(|linux| linux.namespaces().as_ref());
    let network = namespaces
        .into_iter()
        .flatten()
        .find(|namespace| namespace.typ() == LinuxNamespaceType::Network)
        .map_or(Network::Daemon, |namespace| match namespace.path() {
            Some(path) if !path.as_os_str().is_empty() => Network::Join(path.clone()),
            _ => Network::New,
        });
    #[cfg(windows)]
    let network = windows_network(spec, network)?;
    let mut binds = Vec::new();
    for mount in spec.mounts().iter().flatten() {
        let destination = normalize(mount.destination())?;
        let typ = mount.typ().as_deref().unwrap_or_default();
        let options = mount.options().as_deref().unwrap_or_default();
        let served = SERVED_PATHS.iter().any(|served| {
            destination
                .strip_prefix(served)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        if served || IGNORED_MOUNTS.contains(&typ) {
            continue;
        }
        if typ != "bind"
            && !options
                .iter()
                .any(|option| option == "bind" || option == "rbind")
        {
            // TODO: mount other types on the host and serve them as directory binds are served.
            return Err(unsupported(format!("{typ:?} mounts are not supported yet")));
        }
        let source = mount
            .source()
            .clone()
            .filter(|source| source.is_absolute())
            .ok_or_else(|| {
                invalid(format!(
                    "the bind at {destination} needs an absolute source"
                ))
            })?;
        // `rro` (recursively read-only, as runc takes it) makes it read-only whatever follows;
        // otherwise the last `ro` or `rw` decides.
        let read_only = options.iter().any(|o| o == "rro")
            || options
                .iter()
                .rev()
                .find(|o| *o == "ro" || *o == "rw")
                .is_some_and(|o| o == "ro");
        binds.push(Bind {
            source,
            destination,
            read_only,
        });
    }
    let (process, uid) = self::process(process, process.terminal().unwrap_or(false))?;
    let no_annotations = HashMap::new();
    let annotations = spec.annotations().as_ref().unwrap_or(&no_annotations);
    let sysctl = self::sysctl(spec, &network)?;
    Ok(Plan {
        root: root.path().clone(),
        process,
        uid,
        binds,
        egress: egress(annotations)?,
        ingress: ingress(annotations)?,
        publish: published(annotations)?,
        interception: intercepted(annotations)?,
        network,
        sysctl,
        #[cfg(target_os = "linux")]
        resources: resources(spec)?,
        #[cfg(target_os = "linux")]
        cgroup: None,
        #[cfg(windows)]
        layers: layer_folders(spec)?,
    })
}

#[cfg(windows)]
fn layer_folders(spec: &Spec) -> Result<Vec<PathBuf>> {
    let Some(windows) = spec.windows() else {
        return Ok(Vec::new());
    };
    // Even an empty one asks for Hyper-V isolation.
    if windows.hyperv().is_some() {
        return Err(unsupported("Hyper-V isolation is not supported"));
    }
    let folders = windows.layer_folders().iter().flatten();
    Ok(folders.map(PathBuf::from).collect())
}

/// `network`, unless `windows.network` names a namespace. containerd's default spec has a
/// `windows.network` with DNS settings only.
#[cfg(windows)]
fn windows_network(spec: &Spec, network: Network) -> Result<Network> {
    fn named(name: Option<&str>) -> Option<&str> {
        name.filter(|name| !name.is_empty())
    }
    let Some(windows) = (spec.windows().as_ref()).and_then(|windows| windows.network().as_ref())
    else {
        return Ok(network);
    };
    if named(windows.network_shared_container_name().as_deref()).is_some()
        || (windows.endpoint_list().as_ref()).is_some_and(|list| !list.is_empty())
    {
        return Err(unsupported(
            "attaching endpoints or sharing another container's network is not supported: give \
             windows.network.networkNamespace",
        ));
    }
    let Some(namespace) = named(windows.network_namespace().as_deref()) else {
        return Ok(network);
    };
    if network != Network::Daemon {
        return Err(invalid(
            "the spec gives both a Linux and a Windows network namespace",
        ));
    }
    let namespace = namespace.parse().map_err(|error| {
        invalid(format!(
            "windows.network.networkNamespace {namespace:?}: {error}"
        ))
    })?;
    Ok(Network::Hcn(namespace))
}

/// The spec's `net.*` sysctls as paths under `/proc/sys`, in order, which runc sets in a network
/// namespace of the container's own; in the daemon's they are ignored rather than set on the
/// host. The others do not apply. Set before the hooks, they cannot reach an interface a hook
/// creates. An HCN namespace has no counterpart, so it refuses them.
fn sysctl(spec: &Spec, network: &Network) -> Result<Vec<(String, String)>> {
    let sysctl = spec
        .linux()
        .as_ref()
        .and_then(|linux| linux.sysctl().as_ref());
    let mut paths = Vec::new();
    for (key, value) in sysctl.into_iter().flatten() {
        // As sysctl(8) reads it: if `/` separates its first name, `.` is part of names.
        let slashed = key
            .find(['.', '/'])
            .is_some_and(|at| key.as_bytes()[at] == b'/');
        let swap = |c| match c {
            '.' if !slashed => '/',
            '/' if !slashed => '.',
            c => c,
        };
        let path: String = key.chars().map(swap).collect();
        let name = |part: &str| {
            part.bytes().any(|byte| byte != b'.')
                && (part.bytes()).all(|byte| byte.is_ascii_alphanumeric() || b"_-.".contains(&byte))
        };
        if !path.starts_with("net/") || *network == Network::Daemon {
            continue;
        }
        #[cfg(windows)]
        if let Network::Hcn(_) = network {
            return Err(unsupported(format!(
                "the sysctl {key:?} is not supported in an HCN namespace"
            )));
        }
        if !path.split('/').all(name) || value.contains('\0') {
            return Err(invalid(format!("invalid sysctl {key:?}")));
        }
        paths.push((path, value.clone()));
    }
    paths.sort();
    Ok(paths)
}

/// Use Linux separators even on Windows, where `Path` treats `\` and `//` differently.
fn normalize(path: &Path) -> Result<String> {
    let refuse = || {
        invalid(format!(
            "mount destination {} must be below / without .. or NULs",
            path.display()
        ))
    };
    let text = path
        .to_str()
        .filter(|text| text.starts_with('/') && !text.contains('\0'))
        .ok_or_else(refuse)?;
    let mut normalized = String::new();
    for name in text.split('/') {
        match name {
            "" | "." => {}
            ".." => return Err(refuse()),
            name => {
                normalized.push('/');
                normalized.push_str(name);
            }
        }
    }
    if normalized.is_empty() {
        return Err(refuse());
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_annotations_are_the_brokers_lists() {
        let annotations = |k: &str, v: &str| HashMap::from([(k.to_owned(), v.to_owned())]);
        let tcp = egress(&annotations(EGRESS_TCP, "10.0.0.0/8:443,192.0.2.1/32:1-9"));
        let listed: Vec<String> = tcp.unwrap().tcp.iter().map(ToString::to_string).collect();
        assert_eq!(listed, ["10.0.0.0/8:443", "192.0.2.1/32:1-9"]);
        assert!(egress(&annotations(EGRESS_UDP, "")).is_ok_and(|e| e == Egress::default()));
        let udp = |value| ingress(&annotations(INGRESS_UDP, value)).map(|ingress| ingress.udp);
        assert!(udp("10.0.2.1/32,0.0.0.0/0").is_ok_and(|udp| udp[1].to_string() == "0.0.0.0/0"));
        assert!(udp("10.0.0.1/8").is_err() && udp("10.0.0.0/8:80").is_err());
        let bad = "10.0.0.1/8:53 10.0.0.0/33:53 10.0.0.0/8:0 10.0.0.0/8:9-8 10.0.0.0:53 x";
        for bad in bad.split(' ') {
            assert!(egress(&annotations(EGRESS_UDP, bad)).is_err(), "{bad}");
        }
        assert!(egress(&annotations("io.litebox.Egress.tcp", "")).is_err());
        assert!(egress(&annotations("io.other", "")).is_ok());
        let publish = |key, value: &str| published(&annotations(key, value));
        let udp = publish(PUBLISH_UDP, "80:81").unwrap()[0];
        assert_eq!(udp.to_string(), "0.0.0.0:80:81/udp");
        for bad in ["80", "x:80:80", "80:1,127.0.0.1:80:2", "80:1,81:1"] {
            assert!(publish(PUBLISH_TCP, bad).is_err(), "{bad}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resources_are_the_memory_limit_and_the_cpus() {
        let resources = |value: serde_json::Value| {
            let spec: Spec = serde_json::from_value(serde_json::json!({
                "ociVersion": "1.2.0",
                "linux": {"resources": value},
            }))
            .unwrap();
            resources(&spec).unwrap()
        };
        let limited = serde_json::json!({
            "memory": {"limit": 1 << 30},
            "cpu": {"quota": 150_000, "period": 100_000, "cpus": "0-7"},
        });
        let expected = Resources {
            memory: Some(1 << 30),
            cpu_max: Some("150000 100000".into()),
            cpus: Some(2),
        };
        assert_eq!(resources(limited), expected);
        // Linux's default period.
        let quota_only = serde_json::json!({"cpu": {"quota": 200_000, "cpus": "0-3"}});
        assert_eq!(resources(quota_only).cpus, Some(2));
        assert_eq!(resources(serde_json::json!({})), Resources::default());
        let unlimited = resources(serde_json::json!({"memory":{"limit":-1},"cpu":{"quota":-1}}));
        assert_eq!(unlimited.cpus, None);
        assert_eq!(unlimited.memory, None);
        assert_eq!(
            resources(serde_json::json!({"cpu":{"quota":200_000,"period":0}})).cpus,
            Some(2)
        );
        // A CRI pod's totals, in its sandbox's annotations, for its sandbox's VM.
        let mut spec: Spec = serde_json::from_value(serde_json::json!({
            "ociVersion": "1.2.0",
            "annotations": {
                "io.kubernetes.cri.sandbox-memory": "3221225472",
                "io.kubernetes.cri.sandbox-cpu-quota": "250000",
                "io.kubernetes.cri.sandbox-cpu-period": "100000",
            },
            "linux": {"resources": {"memory": {"limit": 1 << 20}}},
        }))
        .unwrap();
        let pod = Resources {
            memory: Some(3 << 30),
            cpu_max: Some("250000 100000".into()),
            cpus: Some(3),
        };
        assert_eq!(super::resources(&spec).unwrap(), pod);
        spec.set_annotations(None);
        assert_eq!(super::resources(&spec).unwrap().memory, Some(1 << 20));
    }

    #[test]
    fn mounts_are_binds_or_ignored() {
        let source = if cfg!(windows) { r"C:\x" } else { "/x" };
        let spec = |mounts: serde_json::Value| -> Spec {
            serde_json::from_value(serde_json::json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs"},
                "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
                "mounts": mounts,
            }))
            .unwrap()
        };
        let plan = plan(&spec(serde_json::json!([
            {"destination": "/proc", "type": "proc"},
            {"destination": "/run", "type": "tmpfs"},
            {"destination": "/dev/x", "type": "bind", "source": source},
            {"destination": "/data/./x/", "type": "none", "source": source, "options": ["rbind", "ro"]},
        ])))
        .unwrap();
        let bind = Bind {
            source: source.into(),
            destination: "/data/x".to_owned(),
            read_only: true,
        };
        assert_eq!(plan.binds, [bind]);
        for (options, read_only) in [
            (serde_json::json!(["rbind", "rro"]), true),
            (serde_json::json!(["rro", "rw"]), true),
            (serde_json::json!(["rw", "ro"]), true),
            (serde_json::json!(["ro", "rw"]), false),
        ] {
            let mounts = serde_json::json!([
                {"destination": "/d", "type": "bind", "source": source, "options": options},
            ]);
            let binds = super::plan(&spec(mounts)).unwrap().binds;
            assert_eq!(binds[0].read_only, read_only, "{options}");
        }
        for bad in [
            serde_json::json!([{"destination": "/a/../b", "type": "bind", "source": source}]),
            serde_json::json!([{"destination": "/a\0b", "type": "bind", "source": source}]),
            serde_json::json!([{"destination": "/a", "type": "bind", "source": "x"}]),
            serde_json::json!([{"destination": "/a", "type": "overlay", "source": source}]),
        ] {
            assert!(super::plan(&spec(bad.clone())).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_network_namespace_is_the_daemon_s_a_joined_or_a_new_one() {
        let spec = |namespace: serde_json::Value, sysctl: serde_json::Value| -> Spec {
            serde_json::from_value(json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs"},
                "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
                "linux": {"namespaces": [namespace], "sysctl": sysctl},
            }))
            .unwrap()
        };
        let sysctl = json!({"net/core/x.y": "1", "net.ipv4.a/b": "2", "kernel.z": "3"});
        let join = Network::Join("/run/x".into());
        // Its own namespace gets the `net.*` ones.
        for (namespace, expected, count) in [
            (json!({"type": "pid"}), Network::Daemon, 0),
            (json!({"type": "network"}), Network::New, 2),
            (json!({"type": "network", "path": ""}), Network::New, 2),
            (json!({"type": "network", "path": "/run/x"}), join, 2),
        ] {
            let plan = plan(&spec(namespace, sysctl.clone())).unwrap();
            assert_eq!((plan.network, plan.sysctl.len()), (expected, count));
        }
        // As paths: a leading `/` keeps `.` in names.
        let joined = plan(&spec(json!({"type": "network", "path": "/x"}), sysctl)).unwrap();
        let paths = [("net/core/x.y", "1"), ("net/ipv4/a.b", "2")];
        let paths = paths.map(|(path, value)| (path.to_owned(), value.to_owned()));
        assert_eq!(joined.sysctl, paths);
        for bad in ["net.ipv4..x", "net/ipv4/../x", "net.ipv4.x y"] {
            assert!(plan(&spec(json!({"type": "network"}), json!({bad: "1"}))).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_networks_are_hcn_namespaces_and_hyper_v_is_not_supported() {
        let plan = |windows: serde_json::Value| {
            super::plan(
                &serde_json::from_value(json!({
                    "ociVersion": "1.2.0",
                    "root": {"path": "rootfs"},
                    "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
                    "windows": windows,
                }))
                .unwrap(),
            )
        };
        let unattached =
            json!({"allowUnqualifiedDNSQuery": true, "endpointList": [], "networkNamespace": ""});
        let accepted =
            plan(json!({"layerFolders": [r"C:\base", r"C:\scratch"], "network": unattached}))
                .unwrap();
        let folders = [r"C:\base", r"C:\scratch"].map(PathBuf::from);
        assert_eq!(
            (accepted.layers, accepted.network),
            (folders.into(), Network::Daemon)
        );
        let namespace = |namespace: &str| json!({"network": {"networkNamespace": namespace}});
        let guid = Guid(0xc3a5_d1e2_0b1c_4d2e_8f30_0123_4567_89ab);
        let joined = plan(namespace("{C3A5D1E2-0b1C-4d2e-8F30-0123456789aB}"));
        assert_eq!(joined.unwrap().network, Network::Hcn(guid));
        assert_eq!(guid.to_string(), "c3a5d1e2-0b1c-4d2e-8f30-0123456789ab");
        let code = |refused: serde_json::Value| match plan(refused) {
            Err(crate::ttrpc::Error::RpcStatus(status)) => status.code(),
            other => panic!("not refused: {:?}", other.map(|plan| plan.network)),
        };
        // `from_str_radix` takes a sign.
        let signed = namespace("+3a5d1e2-0b1c-4d2e-8f30-0123456789ab");
        assert_eq!(code(signed), crate::ttrpc::Code::INVALID_ARGUMENT);
        assert_eq!(
            code(json!({"hyperv": {}})),
            crate::ttrpc::Code::UNIMPLEMENTED
        );
    }
}
