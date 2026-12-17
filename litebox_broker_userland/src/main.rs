// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use std::borrow::Cow;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{Error as IoError, ErrorKind, Result as IoResult};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use clap::Parser;
use litebox_broker_core::fs::FileService;
use litebox_broker_core::fs::composer::Composer;
use litebox_broker_core::fs::in_mem::{InMem, InitialNode};
use litebox_broker_core::fs::inode_allocator::InodeAllocators;
use litebox_broker_core::fs::overlay::Overlay;
use litebox_broker_core::fs::read_only::ReadOnly;
use litebox_broker_core::fs::resolver::Resolver;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_core::fs::shared_storage::SharedFileLimit;
use litebox_broker_core::fs::tar_ro::{EMPTY_TAR_FILE, TarRo};
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_core::random::RandomProvider as _;
use litebox_broker_core::socket::SocketAddressing;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_core::terminal::TerminalEndpoint;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_core::{
    BrokerCore, BrokerCoreLimits, BrokerError, BrokerProcess, PolicyEngine, VsockPolicy, job::Job,
    pid_namespace::PidNamespace,
};
use litebox_broker_core::{
    CallerCredential, DestinationPortRange, DestinationRule, Ipv4Cidr, SocketPolicy,
    SocketPolicyError,
};
use litebox_broker_protocol::fs::{FileMode as Mode, FileUser as UserInfo};
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_protocol::process::PidNamespaceOptions;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_protocol::security::Launch;
use litebox_broker_protocol::socket::Port;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_protocol::vsock_socket::VsockCid;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_userland::builder::BrokerCoreBuilder;
use litebox_broker_userland::fs::LocalFs;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_userland::hybrid_vsock::{DEFAULT_GUEST_CID, HybridVsock, is_guest_cid};
use litebox_broker_userland::mapped_file;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_broker_userland::publish::{InboundInterception, Publishing};
use litebox_broker_userland::publish::{Publish, parse_ipv4_cidr};
use litebox_broker_userland::random::UserlandRandomProvider;
use litebox_broker_userland::stdio::UserlandStdioProvider;
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
use litebox_common_linux::launch;
use litebox_platform::sync::RawSyncPrimitivesProvider;

#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
mod egress_proxy;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;

const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AllowedDestination {
    destination: Ipv4Cidr,
    ports: DestinationPortRange,
}

impl FromStr for AllowedDestination {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (cidr, ports) = value
            .rsplit_once(':')
            .ok_or_else(|| "expected CIDR:PORT or CIDR:START-END".to_owned())?;
        let destination = parse_ipv4_cidr(cidr)?;

        let (start, end) = ports
            .split_once('-')
            .map_or((ports, ports), |(start, end)| (start, end));
        let start = start
            .parse::<u16>()
            .map_err(|error| format!("invalid port: {error}"))?;
        let end = end
            .parse::<u16>()
            .map_err(|error| format!("invalid port: {error}"))?;
        let ports = DestinationPortRange::new(Port(start), Port(end))
            .ok_or_else(|| "port range must be ordered and exclude port zero".to_owned())?;

        Ok(Self { destination, ports })
    }
}

/// A host directory exposed to the guest via `--mount HOST:GUEST` or `--mount-ro HOST:GUEST`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MountSpec {
    host: PathBuf,
    guest: String,
}

impl FromStr for MountSpec {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // Paths may themselves contain colons (e.g. `C:\dir`), so a lone `:` is only accepted
        // when unambiguous; otherwise `::` must separate the two paths.
        let (host, guest) = if let Some((host, guest)) = value.split_once("::") {
            if guest.contains("::") {
                return Err("`::` separator must appear exactly once".to_owned());
            }
            (host, guest)
        } else {
            match value.matches(':').count() {
                0 => return Err("expected HOST_PATH:GUEST_PATH".to_owned()),
                1 => value.split_once(':').unwrap(),
                _ => {
                    return Err(
                        "ambiguous mount with multiple `:`; use HOST_PATH::GUEST_PATH".to_owned(),
                    );
                }
            }
        };
        if host.is_empty() {
            return Err("host path must not be empty".to_owned());
        }
        if !guest.starts_with('/') {
            return Err("guest path must be absolute".to_owned());
        }
        Ok(Self {
            host: PathBuf::from(host),
            guest: guest.to_owned(),
        })
    }
}

#[derive(Parser, Debug)]
#[allow(clippy::struct_excessive_bools)]
struct CliArgs {
    /// Permit HTTP and HTTPS proxy requests to a hostname and destination ports.
    ///
    /// The broker runs a proxy that serves these requests and points the Linux guest's root process
    /// at it through HTTP_PROXY and HTTPS_PROXY. Runners for other guests refuse this option.
    #[arg(long = "allow-host", value_name = "HOST:PORT[-PORT]")]
    allow_host: Vec<String>,
    /// Permit outbound TCP connections to a destination CIDR and port range.
    ///
    /// May be repeated to extend the default guest-network policy for TCP.
    /// `0.0.0.0/0:1-65535` permits every nonzero IPv4 TCP destination.
    #[arg(long, value_name = "CIDR:PORT[-PORT]")]
    allow_tcp_destination: Vec<AllowedDestination>,
    /// Permit outbound UDP traffic to a destination CIDR and port range.
    ///
    /// May be repeated to extend the default guest-network policy for UDP.
    /// `0.0.0.0/0:1-65535` permits every nonzero IPv4 UDP destination.
    #[arg(long, value_name = "CIDR:PORT[-PORT]")]
    allow_udp_destination: Vec<AllowedDestination>,
    /// How guest sockets reach the network. `isolated` gives the guest a private network
    /// (10.0.2.15, with the host at 10.0.2.1). `host` uses the addresses and TCP and UDP ports of
    /// the broker's network namespace (on Windows, its network compartment).
    ///
    /// In host mode, each guest socket is a socket of the namespace, bound at the address and port
    /// the guest asks for. A guest can bind only addresses the namespace owns, whatever
    /// `ip_nonlocal_bind` says. When a wildcard listener closes, its port stays bound on every
    /// address until the sockets it accepted in memory close. --allow-tcp-source admits clients of
    /// guest listeners by their own addresses, and --allow-udp-source admits senders to guest UDP
    /// sockets the same way. Host mode rejects --publish and --publish-listener-ip.
    ///
    /// Guest sockets bind, listen, and share ports by Linux's rules, among themselves and against
    /// other programs' sockets already there. On Windows, three differences remain in these rules
    /// among guest sockets: a socket accepted from a host client takes its listener's SO_REUSEADDR
    /// when it is accepted, not when the client connects; once a socket stops sharing its port,
    /// later binds cannot share it, though Linux may still allow them; and a TCP connection's port
    /// may be bound again once its socket closes, or once the connection ends if only the
    /// connection held the port, though Linux may refuse that until the connection finishes
    /// closing (TIME_WAIT included). A Windows UDP socket bound at 0.0.0.0 keeps reporting the
    /// source address that its first connect chose, as on Linux, but may send from another after
    /// it connects again. Of other programs' sockets, the broker on Windows sees only IPv4 ones,
    /// and not TCP sockets that are bound but neither listen nor connect; it ignores their
    /// connections in TIME_WAIT or being deleted, and counts the others it sees as not sharing
    /// their ports. Programs that bind later follow the host's own rules; on Windows, any that
    /// sets SO_REUSEADDR, or binds an exact address where a guest socket is bound at 0.0.0.0, can
    /// share a guest socket's port.
    ///
    /// In host mode, a guest connection to one of this broker's guest listeners at one of the
    /// namespace's own addresses stays in memory and needs no rule, as does a guest datagram that
    /// one of this broker's guest UDP sockets would receive. Other traffic needs a rule from
    /// --allow-tcp-destination, --allow-udp-destination, or --allow-host (for its proxy), though a
    /// UDP socket may always reply to a sender it admitted. Without a rule, traffic to one of the
    /// namespace's own addresses fails as if nothing were bound there: a connection is refused, and
    /// a datagram is dropped, which a UDP socket connected there sees as a connection-refused
    /// error. Traffic to any other address is denied.
    #[arg(long, value_name = "MODE", default_value = "isolated", value_parser = network_parser())]
    network: SocketAddressing,
    /// Publish guest GUEST_PORT, TCP unless `/udp`, at HOST_IP:HOST_PORT (HOST_IP 0.0.0.0 by
    /// default). The broker holds the host port from its start and serves it while a guest socket
    /// listens on, or is bound to, GUEST_PORT. Clients need --allow-tcp-source or
    /// --allow-udp-source. A UDP port at a loopback HOST_IP reaches only the host.
    #[arg(long, value_name = "[HOST_IP:]HOST_PORT:GUEST_PORT[/tcp|/udp]")]
    publish: Vec<Publish>,
    /// Also publish each other guest TCP listener or explicitly bound UDP socket at HOST_IP and
    /// its own port.
    #[arg(long, value_name = "HOST_IP")]
    publish_listener_ip: Option<Ipv4Addr>,
    /// Admit clients of published TCP ports from CIDR, as the guest sees them (local ones as
    /// 10.0.2.1). With --network host, admit clients of guest TCP listeners from CIDR, by the
    /// clients' own addresses.
    #[arg(long, value_name = "CIDR", value_parser = parse_ipv4_cidr)]
    allow_tcp_source: Vec<Ipv4Cidr>,
    /// Admit senders to published UDP ports from CIDR, as the guest sees them (local ones as
    /// 10.0.2.1). With --network host, admit senders to guest UDP sockets from CIDR, by the
    /// senders' own addresses. Either way, the guest may reply to them.
    #[arg(long, value_name = "CIDR", value_parser = parse_ipv4_cidr)]
    allow_udp_source: Vec<Ipv4Cidr>,
    /// Have the pod's sidecar proxy intercept its containers' TCP connections, as a service mesh's
    /// `iptables` rules do, while it listens; it reads the original destination with
    /// `SO_ORIGINAL_DST`. `outbound=PORT` diverts connections to addresses other than loopback to
    /// the proxy at 127.0.0.1:PORT, except the proxy container's own; destination rules apply to
    /// the proxy's. `inbound=PORT`, with --network host on Linux, gives the proxy listening on PORT
    /// the host clients of the other listeners, except those at loopback or on a port that an
    /// `exclude=PORT` names.
    #[arg(
        long,
        value_name = "outbound=PORT,inbound=PORT,exclude=PORT,...",
        requires = "pod_archive",
        value_parser = parse_pod_sidecar
    )]
    pod_sidecar: Option<PodSidecar>,
    /// Allow using unstable options.
    #[arg(short = 'Z', long = "unstable")]
    unstable: bool,
    /// Run the runner library for this platform as a thread in this broker process.
    ///
    /// This mode does not provide a security boundary between the runner and
    /// broker and is intended only for testing and development.
    #[arg(long, hide = true, requires = "unstable", conflicts_with = "runner")]
    in_process_runner: bool,
    /// Enable the experimental constrained process-duplication path.
    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[arg(
        long,
        hide = true,
        requires = "unstable",
        conflicts_with = "in_process_runner"
    )]
    allow_process_duplication: bool,
    /// Run the root as the guest's init, like Linux's process 1: other guest processes cannot kill
    /// it, and its exit kills them.
    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[arg(long)]
    root_process_as_init: bool,
    /// Local runner executable to launch.
    #[arg(
        long,
        value_name = "PATH",
        value_hint = clap::ValueHint::ExecutablePath,
        required_unless_present = "in_process_runner",
        conflicts_with = "in_process_runner"
    )]
    runner: Option<PathBuf>,
    /// Run the runners and the egress proxy as this host user (the GID defaults to the UID; neither
    /// may be 0 or 4294967295), who must be able to traverse `TMPDIR`, where the runners' control
    /// sockets go.
    #[cfg(target_os = "linux")]
    #[arg(
        long,
        value_name = "UID[:GID]",
        value_parser = linux::parse_runner_user,
        conflicts_with = "in_process_runner"
    )]
    runner_user: Option<(u32, u32)>,
    /// The POSIX user ID a POSIX guest's root process runs as, both real and effective; 1000
    /// without it. User 0 is guest root, with the privileges LiteBox grants root, such as creating
    /// PID namespaces, and none on the host (see `--runner-user`).
    #[arg(
        long,
        value_name = "UID",
        requires = "guest_gid",
        value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX))
    )]
    guest_uid: Option<u32>,
    /// The POSIX group ID a POSIX guest's root process runs as, both real and effective; 1000
    /// without it.
    #[arg(
        long,
        value_name = "GID",
        requires = "guest_uid",
        value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX))
    )]
    guest_gid: Option<u32>,
    /// The supplementary POSIX group IDs of a POSIX guest's root process, comma-separated; none
    /// without it.
    #[arg(
        long,
        value_name = "GID,...",
        value_delimiter = ',',
        value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX))
    )]
    guest_groups: Vec<u32>,
    /// Tar archive to mount as the broker-owned initial file system.
    ///
    /// The archive is mapped into memory rather than copied, so it must not be modified while the
    /// broker runs.
    #[arg(long, value_name = "PATH", value_hint = clap::ValueHint::FilePath)]
    fs_initial_files: Option<PathBuf>,
    /// Treat `--fs-initial-files` as a pod's archive: serve each container's root file system in
    /// it, `/run/containers/<ID>/rootfs`, as a file system of its own.
    #[arg(long, requires_all = ["unstable", "fs_initial_files"])]
    pod_archive: bool,
    /// Mount a host directory at a guest path, with read/write access governed by host
    /// permissions (see `--mount-ro` for read-only access).
    ///
    /// May be repeated. The guest path must be absolute and normalized. If either path contains
    /// `:`, separate them with `::` instead (e.g. `C:\data::/data`).
    #[arg(long = "mount", value_name = "HOST_PATH:GUEST_PATH")]
    mounts: Vec<MountSpec>,
    /// Mount a host directory at a guest path read-only: the guest cannot modify it, but host
    /// changes remain visible.
    ///
    /// May be repeated, with the same syntax as `--mount`.
    #[arg(long = "mount-ro", value_name = "HOST_PATH:GUEST_PATH")]
    read_only_mounts: Vec<MountSpec>,
    /// Bridge the guest's vsock sockets to host Unix sockets at PATH, as hybrid vsock.
    ///
    /// To reach guest port N, a host process connects to PATH, sends `CONNECT N\n`, and reads back
    /// an `OK ...\n` line. When the guest connects to host port N, the broker connects to the Unix
    /// socket `PATH_N`, which a host process must be listening on. This is the convention of
    /// Firecracker and Cloud Hypervisor.
    ///
    /// PATH must not already exist; the broker creates it and removes it on exit. PATH's directory
    /// must be writable only by the broker's user.
    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[arg(long, value_name = "PATH", value_hint = clap::ValueHint::FilePath)]
    vsock_uds: Option<PathBuf>,
    /// The guest's vsock CID, with `--vsock-uds`: neither 0, 1, 2 (the host), nor 4294967295.
    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_GUEST_CID.0,
        requires = "vsock_uds",
        value_parser = parse_vsock_guest_cid
    )]
    vsock_guest_cid: u32,
    /// Opaque arguments to pass to the local runner without interpretation.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true, value_hint = clap::ValueHint::CommandWithArguments)]
    runner_arguments: Vec<OsString>,
}

/// See `--pod-sidecar`.
#[derive(Clone, Debug, Default)]
struct PodSidecar {
    outbound: Option<u16>,
    inbound: Option<u16>,
    excluded: Vec<u16>,
}

fn parse_pod_sidecar(value: &str) -> Result<PodSidecar, String> {
    let mut sidecar = PodSidecar::default();
    for entry in value.split(',') {
        let (key, port) = entry
            .split_once('=')
            .ok_or_else(|| format!("{entry:?} is not KEY=PORT"))?;
        let port = match port.parse::<u16>() {
            Ok(port) if port != 0 => port,
            _ => return Err(format!("{port:?} is not a nonzero port")),
        };
        match key {
            "outbound" if sidecar.outbound.is_none() => sidecar.outbound = Some(port),
            "inbound" if sidecar.inbound.is_none() => sidecar.inbound = Some(port),
            "exclude" => sidecar.excluded.push(port),
            _ => return Err(format!("unexpected {key:?}")),
        }
    }
    if sidecar.inbound.is_none() && !sidecar.excluded.is_empty() {
        return Err("exclude needs inbound".to_owned());
    }
    Ok(sidecar)
}

/// A guest's vsock CID ([`is_guest_cid`]).
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn parse_vsock_guest_cid(value: &str) -> Result<u32, String> {
    let cid = value
        .parse::<u32>()
        .map_err(|error| format!("invalid CID: {error}"))?;
    if !is_guest_cid(VsockCid(cid)) {
        return Err(format!("CID {cid} is reserved, not a guest's"));
    }
    Ok(cid)
}

/// Any vsock socket with a hybrid-vsock bridge (`--vsock-uds`), else none.
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn configured_vsock_policy(vsock_uds: bool) -> VsockPolicy {
    if vsock_uds {
        VsockPolicy::any()
    } else {
        VsockPolicy::deny()
    }
}

/// Builds the broker core with the published ports of `args` and, if it names one, the hybrid
/// vsock bridge at `--vsock-uds` as its vsock provider until the returned owner drops. The bridge
/// starts first, so one that fails leaves the process's only core unbuilt.
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn build_broker(
    policy: PolicyEngine,
    limits: BrokerCoreLimits,
    args: &CliArgs,
) -> Result<(Arc<BrokerCore>, Option<HybridVsock>), Box<dyn Error>> {
    let vsock = (args.vsock_uds.as_deref())
        .map(|path| start_vsock_bridge(path, VsockCid(args.vsock_guest_cid)))
        .transpose()?;
    let mut builder = BrokerCoreBuilder::new(policy)
        .with_limits(limits)
        .with_publishing(Publishing {
            rules: args.publish.clone(),
            listener_ip: args.publish_listener_ip,
            tcp_sources: args.allow_tcp_source.clone(),
            udp_sources: args.allow_udp_source.clone(),
            inbound_interception: (args.pod_sidecar.as_ref()).and_then(|sidecar| {
                Some(InboundInterception {
                    port: sidecar.inbound?,
                    excluded_ports: sidecar.excluded.clone(),
                })
            }),
        })
        .with_addressing(args.network);
    if let Some(vsock) = &vsock {
        builder = builder.with_vsock_provider(vsock.provider());
    }
    Ok((builder.build()?, vsock))
}

/// Parses `--network` as a [`SocketAddressing`]: `isolated` or `host`.
fn network_parser() -> impl clap::builder::TypedValueParser<Value = SocketAddressing> {
    use clap::builder::TypedValueParser as _;
    clap::builder::PossibleValuesParser::new(["isolated", "host"]).map(|mode| {
        if mode == "host" {
            SocketAddressing::Host
        } else {
            SocketAddressing::Isolated
        }
    })
}

/// Starts the hybrid vsock bridge at `path`, its ephemeral ports seeded at random.
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn start_vsock_bridge(path: &Path, guest_cid: VsockCid) -> IoResult<HybridVsock> {
    let mut seed = [0; size_of::<u64>()];
    UserlandRandomProvider
        .fill(&mut seed)
        .map_err(|_| IoError::other("no randomness for the vsock ports"))?;
    HybridVsock::start(path, guest_cid, u64::from_ne_bytes(seed))
}

#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn create_pid_namespace(
    core: &BrokerCore,
    args: &CliArgs,
) -> Result<Arc<PidNamespace>, BrokerError> {
    let options = if args.root_process_as_init {
        PidNamespaceOptions::INIT
    } else {
        PidNamespaceOptions::default()
    };
    PidNamespace::with_options(core, options).map(Arc::new)
}

fn create_file_service<Platform>(
    initial_files: Option<&Path>,
    pod_archive: bool,
    mounts: &[MountSpec],
    read_only_mounts: &[MountSpec],
    max_shared_files: usize,
    stdio: Arc<UserlandStdioProvider>,
) -> IoResult<Arc<dyn FileService>>
where
    Platform: RawSyncPrimitivesProvider,
{
    let writable_directory = |owner| InitialNode::Directory {
        mode: Mode::RWXU | Mode::RWXG | Mode::RWXO,
        owner,
    };

    let tar_data = match initial_files {
        Some(path) => {
            if path.extension().and_then(|extension| extension.to_str()) != Some("tar") {
                return Err(IoError::new(
                    ErrorKind::InvalidInput,
                    format!("expected a .tar file, found {}", path.display()),
                ));
            }
            // SAFETY: As documented on `--fs-initial-files`, the archive must not be modified
            // while the broker runs.
            Cow::Borrowed(unsafe { mapped_file::map_static(path) }?)
        }
        None => Cow::Borrowed(EMPTY_TAR_FILE),
    };
    // One limit (`BrokerCoreLimits::max_shared_files`) bounds the host resources of every
    // guest's files. Mapped files keep their slots until deleted, so one guest can use them
    // all up and make other guests' mappings fail as out of memory (see
    // `InMem::with_shared_memory`). Zero keeps every file in broker memory.
    let shared_memory = litebox_broker_userland::shared_objects::host_memory_provider()
        .filter(|_| max_shared_files != 0)
        .map(|provider| (provider, Arc::new(SharedFileLimit::new(max_shared_files))));
    let in_mem = |entries: Vec<(String, InitialNode)>, allocators: &InodeAllocators| {
        let in_mem = InMem::<Platform>::new_initialized(entries, allocators.next());
        match &shared_memory {
            Some((provider, limit)) => {
                in_mem.with_shared_memory(Arc::clone(provider), Arc::clone(limit))
            }
            None => in_mem,
        }
    };
    let devices = move |allocator| {
        litebox_broker_core::fs::devices::Devices::new(
            allocator,
            Arc::clone(&stdio) as Arc<dyn litebox_broker_core::stdio::StdioProvider>,
            Arc::new(UserlandRandomProvider),
        )
    };
    let mut containers = Vec::new();
    let mut builder = Composer::<Platform>::builder().runtime_devices(devices.clone());
    if let Some((provider, limit)) = &shared_memory {
        builder = builder.runtime_shared_memory(Arc::clone(provider), Arc::clone(limit));
    }
    let mut builder = builder
        .mount_nestable("/", |allocators| {
            let upper = in_mem(
                vec![
                    ("/tmp".to_owned(), writable_directory(UserInfo::ROOT)),
                    ("/registry".to_owned(), writable_directory(UserInfo::ROOT)),
                ],
                allocators,
            );
            let tar = TarRo::new(tar_data, allocators.next());
            if pod_archive {
                containers = tar.container_roots();
            }
            Overlay::<Platform>::new(upper, tar, allocators.next())
        })
        .mount("/proc", litebox_broker_core::fs::procfs::ProcFs::new)
        .mount("/dev", &devices);
    for (root, tar) in containers {
        // Only what the containerd shim put in the archive, with the root's mode and owner too.
        let (mode, owner) = tar.root_mode_and_owner();
        builder = builder
            .mount_nestable(&root, |allocators| {
                let root = InitialNode::Directory { mode, owner };
                let upper = in_mem(vec![("/".to_owned(), root)], allocators);
                Overlay::<Platform>::new(upper, tar, allocators.next())
            })
            .mount(
                &format!("{root}/proc"),
                litebox_broker_core::fs::procfs::ProcFs::new,
            )
            .mount(&format!("{root}/dev"), &devices);
    }
    let mounts = mounts
        .iter()
        .map(|mount| (mount, false))
        .chain(read_only_mounts.iter().map(|mount| (mount, true)));
    // In a pod, mounts of one host directory are bind mounts of each other.
    let mut pod_mounts: Vec<(&Path, LocalFs)> = Vec::new();
    for (mount, read_only) in mounts {
        let alias = (pod_mounts.iter())
            .find(|(host, _)| *host == mount.host)
            .map(|(_, local)| local.alias());
        // A pod's containers see their mounts as a Linux bind mount shows them.
        let local = |allocator| {
            if let Some(alias) = alias {
                return Ok(alias);
            }
            let local = LocalFs::new(&mount.host, allocator)?;
            if !pod_archive {
                return Ok(local);
            }
            let local = local.with_verbatim_links();
            pod_mounts.push((&mount.host, local.alias()));
            Ok::<_, IoError>(local)
        };
        let result = if read_only {
            builder.try_mount(&mount.guest, |allocator| {
                local(allocator).map(ReadOnly::new)
            })
        } else {
            builder.try_mount(&mount.guest, local)
        };
        builder = result.map_err(|error| {
            IoError::new(
                error.kind(),
                format!("failed to mount {}: {error}", mount.host.display()),
            )
        })?;
    }
    let backend = builder.build().map_err(|error| {
        IoError::new(
            ErrorKind::InvalidInput,
            format!("failed to construct broker file service: {error}"),
        )
    })?;
    Ok(Arc::new(Resolver::<Platform, _>::new(backend)))
}

fn runner_command_arguments(
    args: &CliArgs,
    control_channel: &OsStr,
    proxy_url: Option<&str>,
) -> Vec<OsString> {
    let mut runner_arguments = vec![
        OsString::from("--unstable"),
        OsString::from("--broker-control-channel"),
        control_channel.to_os_string(),
    ];
    if let Some(proxy_url) = proxy_url {
        runner_arguments.push(OsString::from("--broker-proxy-url"));
        runner_arguments.push(OsString::from(proxy_url));
    }
    runner_arguments.extend(root_runner_arguments(args));
    runner_arguments
}

/// The opaque arguments of the root process's runner: the guest user's, if any, then the given
/// ones. The processes the root starts get their users from it.
fn root_runner_arguments(args: &CliArgs) -> Vec<OsString> {
    let mut arguments = Vec::new();
    // The broker holds the root's credential (see `guest_launch`), but runners still present
    // their own ids until their shims read the broker's.
    if let (Some(uid), Some(gid)) = (args.guest_uid, args.guest_gid) {
        for (option, id) in [("--guest-uid", uid), ("--guest-gid", gid)] {
            arguments.extend([OsString::from(option), OsString::from(id.to_string())]);
        }
    }
    arguments.extend(args.runner_arguments.iter().cloned());
    arguments
}

/// The root process's launch: a Linux guest's, with the guest ids the arguments name, or the
/// default ones.
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn guest_launch(args: &CliArgs) -> Result<Launch, Box<dyn Error>> {
    let (uid, gid) = args
        .guest_uid
        .zip(args.guest_gid)
        .unwrap_or((launch::DEFAULT_UID, launch::DEFAULT_GID));
    launch::posix_launch(
        launch::GuestFlavor::Linux,
        launch::PosixDomains::DEFAULT,
        uid,
        gid,
        &args.guest_groups,
    )
    .map_err(|error| format!("invalid guest ids: {error}").into())
}

#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn run_runner_instance(
    args: &CliArgs,
    proxy_url: Option<&str>,
    core: &Arc<BrokerCore>,
    pid_namespace: Arc<PidNamespace>,
    fs: Arc<dyn FileService>,
    terminal: Option<Arc<dyn TerminalEndpoint>>,
) -> Result<(), Box<dyn Error>> {
    let runner_path = args.runner.as_ref().ok_or_else(|| {
        IoError::new(
            ErrorKind::InvalidInput,
            "--runner is required outside in-process mode",
        )
    })?;
    let mut config = litebox_broker_userland::runner::RunnerConfig::new(
        runner_path.clone(),
        root_runner_arguments(args),
    );
    if let Some(proxy_url) = proxy_url {
        config = config.with_proxy_url(proxy_url.to_owned());
    }
    #[cfg(target_os = "linux")]
    if args.allow_process_duplication {
        config = config.with_aslr_disabled();
    }
    #[cfg(target_os = "linux")]
    let config = config.with_runner_user(args.runner_user);
    let runner_status = litebox_broker_userland::runner::run_to_completion(
        config,
        core,
        pid_namespace,
        fs,
        terminal,
        guest_launch(args)?,
    )?;
    if !runner_status.success() {
        return Err(IoError::other(format!("runner exited with {runner_status}")).into());
    }
    Ok(())
}

/// Creates the in-process runner's root process, in a new job, with the launch the
/// arguments name (see [`guest_launch`]), and runs `run` with it, ending it once
/// `run` returns. The runner's host-guaranteed control channel authenticates as
/// this process.
#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn with_in_process_root(
    args: &CliArgs,
    core: &Arc<BrokerCore>,
    pid_namespace: Arc<PidNamespace>,
    fs: Arc<dyn FileService>,
    terminal: Option<Arc<dyn TerminalEndpoint>>,
    run: impl FnOnce(&Arc<BrokerProcess>) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let root = core.create_process(
        CallerCredential::HostGuaranteed,
        &pid_namespace,
        &fs,
        &Job::new(None),
        litebox_broker_host::default_host_names(),
        terminal,
        guest_launch(args)?,
    )?;
    let result = run(&root);
    // A failed association, such as one whose worker panicked, keeps the root's IDs from reuse.
    root.retire(result.is_ok());
    result
}

type InProcessRunnerResult = Result<i32, String>;

fn finish_in_process_runner(
    runner: JoinHandle<InProcessRunnerResult>,
    association_result: IoResult<()>,
) -> Result<(), Box<dyn Error>> {
    if let Err(error) = &association_result
        && !runner.is_finished()
    {
        return Err(
            IoError::new(error.kind(), format!("broker association failed: {error}")).into(),
        );
    }

    let runner_result = runner
        .join()
        .map_err(|_| IoError::other("in-process runner thread panicked"))?;
    match (runner_result, association_result) {
        (Ok(0), Ok(())) => Ok(()),
        (Ok(exit_code), Ok(())) => Err(IoError::other(format!(
            "in-process runner exited with status code {exit_code}"
        ))
        .into()),
        (Err(runner_error), Ok(())) => {
            Err(IoError::other(format!("in-process runner failed: {runner_error}")).into())
        }
        (Ok(0), Err(association_error)) => Err(association_error.into()),
        (Ok(exit_code), Err(association_error)) => Err(IoError::other(format!(
            "in-process runner exited with status code {exit_code}; \
             broker association failed: {association_error}"
        ))
        .into()),
        (Err(runner_error), Err(association_error)) => Err(IoError::other(format!(
            "in-process runner failed: {runner_error}; \
             broker association failed: {association_error}"
        ))
        .into()),
    }
}

fn configured_socket_policy(
    allowed_tcp_destinations: &[AllowedDestination],
    allowed_udp_destinations: &[AllowedDestination],
) -> Result<SocketPolicy, SocketPolicyError> {
    let mut policy = SocketPolicy::guest_network();
    if !allowed_tcp_destinations.is_empty() {
        let rules = destination_rules(allowed_tcp_destinations);
        policy = policy.with_tcp_destination_rules(&rules)?;
    }
    if !allowed_udp_destinations.is_empty() {
        let rules = destination_rules(allowed_udp_destinations);
        policy = policy.with_udp_destination_rules(&rules)?;
    }
    Ok(policy)
}

fn destination_rules(allowed_destinations: &[AllowedDestination]) -> Vec<DestinationRule> {
    allowed_destinations
        .iter()
        .map(|allowed| {
            DestinationRule::new(
                CallerCredential::HostGuaranteed,
                allowed.destination,
                allowed.ports,
            )
        })
        .collect()
}

fn accept_runner_channel<Channel>(
    deadline: Instant,
    channel_name: &'static str,
    mut runner_status: impl FnMut() -> IoResult<Option<String>>,
    mut try_accept: impl FnMut() -> IoResult<Channel>,
) -> IoResult<Channel> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(IoError::new(
                ErrorKind::TimedOut,
                format!("timed out waiting for runner {channel_name} channel"),
            ));
        }
        if let Some(status) = runner_status()? {
            return Err(IoError::new(
                ErrorKind::BrokenPipe,
                format!("runner {status} before connecting its {channel_name} channel"),
            ));
        }
        match try_accept() {
            Ok(channel) => return Ok(channel),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        std::thread::sleep(remaining.min(ACCEPT_RETRY_DELAY));
    }
}

#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = CliArgs::parse();
    #[cfg(target_os = "linux")]
    raise_open_file_limit();
    #[cfg(target_os = "linux")]
    // Terminal workers are host threads, so guest signals must not reach them.
    let stdio = Arc::new(litebox_platform_linux_userland::with_guest_signals_blocked(
        UserlandStdioProvider::open_terminal,
    )?);
    #[cfg(not(target_os = "linux"))]
    let stdio = Arc::new(UserlandStdioProvider::default());
    #[cfg(target_os = "linux")]
    let result = linux::run(args, Arc::clone(&stdio));
    #[cfg(all(windows, target_arch = "x86_64"))]
    let result = windows::run(args, Arc::clone(&stdio));
    // Guest output accepted before the runner exited must reach the host.
    stdio.flush();
    stdio.close_terminal()?;
    result
}

#[cfg(not(any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
fn main() {}

/// Raises the soft limit on open descriptors as far as the hard limit allows.
#[cfg(target_os = "linux")]
fn raise_open_file_limit() {
    // The kernel's default `fs.nr_open`, above which the limit cannot be raised.
    const MAX_OPEN_FILES: u64 =
        litebox_broker_protocol::process::ResourceLimit::MAX_OPEN_FILES as u64;
    let mut limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
    let target = limit.maximum.unwrap_or(MAX_OPEN_FILES).min(MAX_OPEN_FILES);
    if limit.current.is_none_or(|current| current >= target) {
        return;
    }
    limit.current = Some(target);
    if let Err(error) = rustix::process::setrlimit(rustix::process::Resource::Nofile, limit) {
        litebox_util_log::warn!(
            error:% = error;
            "failed to raise the open file limit"
        );
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use litebox_broker_protocol::socket::Ipv4Address;

    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[test]
    fn cli_mounts_and_read_only_mounts_reach_the_file_service() {
        #[cfg(target_os = "linux")]
        use litebox_broker_platform_linux_userland::LinuxSyncPrimitivesProvider as Platform;
        #[cfg(windows)]
        use litebox_broker_platform_windows_userland::WindowsSyncPrimitivesProvider as Platform;
        use litebox_broker_protocol::fs::FileError;

        let writable = tempfile::tempdir().unwrap();
        let read_only = tempfile::tempdir().unwrap();
        let args = CliArgs::try_parse_from([
            "litebox-broker-userland",
            "--mount",
            format!("{}::/rw", writable.path().display()).as_str(),
            "--mount-ro",
            format!("{}::/ro", read_only.path().display()).as_str(),
            "--runner",
            "runner",
            "guest",
        ])
        .unwrap();
        let fs = create_file_service::<Platform>(
            None,
            false,
            &args.mounts,
            &args.read_only_mounts,
            litebox_broker_core::BrokerCoreLimits::DEFAULT.max_shared_files,
            Arc::new(UserlandStdioProvider::default()),
        )
        .unwrap();

        assert!(matches!(
            fs.mkdir(None, "/rw/new", UserInfo::ROOT.into(), Mode::RWXU),
            Ok(Ok(()))
        ));
        assert!(matches!(
            fs.mkdir(None, "/ro/new", UserInfo::ROOT.into(), Mode::RWXU),
            Ok(Err(FileError::ReadOnlyFs))
        ));
        assert!(writable.path().join("new").is_dir());
        assert_eq!(std::fs::read_dir(read_only.path()).unwrap().count(), 0);
    }

    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[test]
    fn cli_guest_ids_build_the_root_launch() {
        let parse = |extra: &[&str]| {
            CliArgs::try_parse_from(
                ["litebox-broker-userland"]
                    .iter()
                    .chain(extra)
                    .chain(&["--runner", "runner", "guest"]),
            )
        };
        let launch_of = |extra: &[&str]| guest_launch(&parse(extra).unwrap()).unwrap();
        assert_eq!(
            launch_of(&[]),
            launch::default_posix_launch(launch::GuestFlavor::Linux)
        );
        assert_eq!(
            launch_of(&[
                "--guest-uid",
                "0",
                "--guest-gid",
                "5",
                "--guest-groups",
                "7,3,7"
            ]),
            launch::posix_launch(
                launch::GuestFlavor::Linux,
                launch::PosixDomains::DEFAULT,
                0,
                5,
                &[3, 7],
            )
            .unwrap()
        );
        assert_eq!(
            launch_of(&["--guest-groups", "4"]),
            launch::posix_launch(
                launch::GuestFlavor::Linux,
                launch::PosixDomains::DEFAULT,
                launch::DEFAULT_UID,
                launch::DEFAULT_GID,
                &[4],
            )
            .unwrap()
        );

        let error = parse(&["--guest-uid", "0"]).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        let error = parse(&["--guest-groups", "1,4294967295"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[test]
    fn cli_rejects_process_duplication_with_in_process_runner() {
        let error = CliArgs::try_parse_from([
            "litebox-broker-userland",
            "--unstable",
            "--in-process-runner",
            "--allow-process-duplication",
            "guest",
        ])
        .unwrap_err();

        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[test]
    fn cli_accepts_vsock_uds_with_a_guest_cid() {
        let parse = |extra: &[&str]| {
            CliArgs::try_parse_from(
                ["litebox-broker-userland"]
                    .iter()
                    .chain(extra)
                    .chain(&["--runner", "runner", "guest"]),
            )
        };
        let args = parse(&[]).unwrap();
        assert_eq!(args.vsock_uds, None);
        assert_eq!(
            configured_vsock_policy(args.vsock_uds.is_some()),
            VsockPolicy::deny()
        );

        let args = parse(&["--vsock-uds", "/run/vsock.sock"]).unwrap();
        assert_eq!(
            args.vsock_uds.as_deref(),
            Some(Path::new("/run/vsock.sock"))
        );
        assert_eq!(args.vsock_guest_cid, DEFAULT_GUEST_CID.0);
        assert_eq!(
            configured_vsock_policy(args.vsock_uds.is_some()),
            VsockPolicy::any()
        );

        assert_eq!(
            parse(&["--vsock-uds", "v", "--vsock-guest-cid", "4294967294"])
                .unwrap()
                .vsock_guest_cid,
            u32::MAX - 1
        );

        for cid in ["2", "4294967295", "x"] {
            let error = parse(&["--vsock-uds", "v", "--vsock-guest-cid", cid]).unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "CID {cid}"
            );
        }
        let error = parse(&["--vsock-guest-cid", "5"]).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    /// Builds the process's only broker core: nextest runs each test in its own process.
    #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
    #[test]
    fn a_bridge_that_fails_to_start_leaves_the_broker_buildable() {
        use litebox_broker_core::ObjectRights;

        // Not `Path::exists`, which on Windows follows a Unix socket's file.
        let exists = |path: &Path| std::fs::symlink_metadata(path).is_ok();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vsock");
        let program = ["litebox-broker-userland", "--vsock-uds"].map(OsStr::new);
        let runner = ["--runner", "runner", "guest"].map(OsStr::new);
        let args = program.into_iter().chain([path.as_os_str()]).chain(runner);
        let args = CliArgs::try_parse_from(args).unwrap();
        let build = || {
            build_broker(
                PolicyEngine::with_host_guaranteed_rights(ObjectRights::all())
                    .with_vsock_policy(VsockPolicy::any()),
                BrokerCoreLimits::DEFAULT,
                &args,
            )
        };
        std::fs::write(&path, b"").unwrap();
        let Err(error) = build() else {
            panic!("the bridge started on an existing path");
        };
        assert_eq!(
            error.downcast_ref::<IoError>().unwrap().kind(),
            ErrorKind::AddrInUse
        );
        std::fs::remove_file(&path).unwrap();
        let (broker, vsock) = build().unwrap();
        assert!(vsock.is_some());
        assert!(exists(&path));
        drop(broker);
        drop(vsock);
        assert!(!exists(&path));
    }

    #[test]
    fn destination_argument_parses_canonical_cidr_and_ports() {
        let allowed = "203.0.113.0/24:443-444"
            .parse::<AllowedDestination>()
            .unwrap();

        assert_eq!(
            allowed,
            AllowedDestination {
                destination: Ipv4Cidr::new(Ipv4Address([203, 0, 113, 0]), 24).unwrap(),
                ports: DestinationPortRange::new(Port(443), Port(444)).unwrap(),
            }
        );
        assert!("203.0.113.1/24:443".parse::<AllowedDestination>().is_err());
        assert!("203.0.113.0/24:0".parse::<AllowedDestination>().is_err());
    }

    #[test]
    fn destination_arguments_extend_the_guest_network_default_by_protocol() {
        assert_eq!(
            configured_socket_policy(&[], &[]).unwrap(),
            SocketPolicy::guest_network()
        );

        let tcp = "0.0.0.0/0:80".parse::<AllowedDestination>().unwrap();
        let udp = "10.0.2.1/32:53".parse::<AllowedDestination>().unwrap();
        let proxy = "10.0.2.1/32:3128".parse::<AllowedDestination>().unwrap();
        let policy = configured_socket_policy(&[tcp, proxy], &[udp]).unwrap();
        let tcp_rules = policy.tcp_destination_rules().unwrap();
        assert_eq!(tcp_rules.len(), 2);
        assert_eq!(
            tcp_rules[0],
            DestinationRule::new(CallerCredential::HostGuaranteed, tcp.destination, tcp.ports,)
        );
        assert_eq!(
            tcp_rules[1],
            DestinationRule::new(
                CallerCredential::HostGuaranteed,
                proxy.destination,
                proxy.ports,
            )
        );
        let udp_rules = policy.udp_destination_rules().unwrap();
        assert_eq!(udp_rules.len(), 1);
        assert_eq!(
            udp_rules[0],
            DestinationRule::new(CallerCredential::HostGuaranteed, udp.destination, udp.ports,)
        );
    }
}
