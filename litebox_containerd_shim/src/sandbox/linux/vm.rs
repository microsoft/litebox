// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The VM backends: `litebox_runner_vm_kernel` in a VMM, QEMU ([`qemu`]) or Cloud Hypervisor
//! ([`cloud_hypervisor`]), which boots the guest service as process 1. The guardian runs the VMM,
//! whose pid is the broker's, and its daemons.
//!
//! The payload, the VMM's initrd, holds the VM's Linux runner, the root archive, the `policy` (the
//! egress, publishing, ingress and TCP interception rules), and the `binds` (see
//! `litebox_broker_vm_kernel`'s docs). Directory binds, which need mount privilege, are served by
//! one `virtiofsd` (see [`share`]); `virtiofsd` runs without its sandbox, which needs user
//! namespaces, as the broker's user.
//!
//! For direct attachment, the VMM inherits the TAP (see [`network`]) and the
//! kernel reads the pod's IPv4 configuration from the payload's `network` file.
//!
//! Otherwise the VMM forwards each published host endpoint through its NAT. So a UDP port
//! is published only at a host IP, as replies from the unspecified one would leave from another IP
//! than the client sent to; TCP clients on loopback addresses other than 127.0.0.1 also appear as
//! 10.0.2.1, and UDP ones do through passt, but QEMU passes them on as they are, a source that the
//! kernel drops as Linux does; and a UDP reply reaches its client only while the VMM keeps the
//! flow, as through a Linux NAT.
//! The VMM's stdout is the kernel's log, and its stderr the processes' output. The vhost-user
//! daemons map the guest's memory: `virtiofsd`, QEMU's `vhost-device-vsock`, and Cloud
//! Hypervisor's passt, which faces remote peers.
//!
//! The kernel and the runner are next to this executable unless `LITEBOX_VM_KERNEL` or
//! `LITEBOX_VM_RUNNER` name them, and must be of this executable's build. The VMM, `virtiofsd` and
//! passt are, unless their variables name them, the first that the broker's user can run next to
//! this executable, on the `PATH`, or in `/usr/libexec`, where distributions install `virtiofsd`.

mod cloud_hypervisor;
pub(super) mod network;
mod qemu;
mod share;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek as _, SeekFrom};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use litebox_broker_core::MAX_DESTINATION_RULES;
use tar_core::EntryType;
use tar_core::builder::EntryBuilder;

use super::super::{StateDir, program};
use super::guardian::LISTENER_FD;
use crate::rootfs::{GUEST_ID, append, finish};
use crate::spec::{Bind, Egress, Ingress, Plan, Protocol, Publish};
use crate::{Result, Vmm, internal, invalid, unsupported};

/// The kernel's line once its vsock device runs, which connections wait for (see
/// `litebox_runner_vm_kernel`'s `devices::VSOCK_STARTED`).
pub const VSOCK_STARTED: &str = "[litebox] vsock device started";

/// The VM kernel's command line: the guest service runs as guest root, which may create the
/// containers' PID namespaces.
fn kernel_command_line() -> String {
    format!(
        "litebox.log=info litebox.guest_uid={GUEST_ID} litebox.guest_gid={GUEST_ID} \
         litebox.pod_archive=1"
    )
}

/// The installed names of the VM's kernel, its Linux runner and the virtio-fs daemon.
const KERNEL: &str = "litebox_runner_vm_kernel";
const RUNNER: &str = "litebox_runner_linux_on_vm_userland";
const VIRTIOFSD: &str = "virtiofsd";
/// The share's virtio-fs tag, which its `binds` name.
const SHARE_TAG: &str = "share";
/// Guest RAM besides the payload's without a memory limit.
const DEFAULT_MEMORY_MIB: u64 = 2048;
/// Guest RAM besides a memory limit's and the payload's, for the kernel and the guest service.
const OVERHEAD_MEMORY_MIB: u64 = 128;
/// The most guest RAM the kernel uses: its direct map's 512 GiB, less q35's hole below 4 GiB.
const MAX_MEMORY_MIB: u64 = (512 - 2) << 10;

/// Fails if the VM of `vmm` cannot run `plan`: on hosts other than x86-64, with more egress
/// destinations of a protocol than its kernel's broker takes, with a UDP port published at the
/// unspecified host IP (see the module's docs), or as the VMM's own check fails.
pub fn check(vmm: Vmm, plan: &Plan) -> Result<()> {
    if cfg!(not(target_arch = "x86_64")) {
        return Err(unsupported("the VM backend runs on x86-64 hosts only"));
    }
    if vmm == Vmm::CloudHypervisor {
        cloud_hypervisor::check(plan)?;
    }
    let unspecified = (plan.publish.iter())
        .find(|rule| rule.protocol == Protocol::Udp && rule.host.ip().is_unspecified());
    if let Some(rule) = unspecified {
        return Err(unsupported(format!(
            "the VM backend publishes UDP only at a host IP, unlike {rule} (io.litebox.publish.udp)"
        )));
    }
    for (protocol, destinations) in [("tcp", &plan.egress.tcp), ("udp", &plan.egress.udp)] {
        if destinations.len() > MAX_DESTINATION_RULES {
            return Err(invalid(format!(
                "io.litebox.egress.{protocol} names {} destinations, more than the broker's \
                 {MAX_DESTINATION_RULES}",
                destinations.len()
            )));
        }
    }
    Ok(())
}

/// Host memory for the VMM, page tables and device daemons besides guest RAM.
pub(super) const VMM_OVERHEAD_MIB: u64 = 256;

/// The guest's vsock CID, local to its VM.
const GUEST_CID: &str = "3";

/// `/dev/kvm`'s group, for the VM's processes to open it, unless it is root's or the overflow
/// group (one the user namespace does not map).
pub fn kvm_group() -> Option<libc::gid_t> {
    let gid = std::fs::metadata("/dev/kvm").ok()?.gid();
    let overflow: libc::gid_t = std::fs::read_to_string("/proc/sys/kernel/overflowgid")
        .ok()?
        .trim()
        .parse()
        .ok()?;
    (gid != 0 && gid != overflow).then_some(gid)
}

/// Lets the VMM, of the broker's user `uid`:`gid`, reopen `stderr`, its own, for the VM's console.
pub fn give_stderr(stderr: &impl AsFd, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::fchown(stderr, Some(uid), Some(gid))
}

/// The guardian's `PATH`, where it finds the VM's programs that their variables do not name (see
/// the module's docs): as the broker's user, it skips those it cannot run.
fn search_path() -> Result<OsString> {
    let beside = std::env::current_exe().unwrap_or_default();
    // glibc's default, without a `PATH`.
    let path = std::env::var_os("PATH").unwrap_or_else(|| "/bin:/usr/bin".into());
    let dirs = (beside.parent().map(Path::to_path_buf).into_iter())
        .chain(std::env::split_paths(&path))
        .chain(std::iter::once(PathBuf::from("/usr/libexec")));
    std::env::join_paths(dirs)
        .map_err(|error| internal(format!("cannot search for the VM's programs: {error}")))
}

/// The most CPUs the kernel starts (`litebox_platform_vm_kernel`'s `MAX_CPUS`).
const MAX_CPUS: usize = 64;

/// The VM's CPUs: the `requested` ones, at least one, and at most `host` and [`MAX_CPUS`].
fn cpus(requested: Option<u32>, host: usize) -> usize {
    requested
        .map_or(1, |cpus| usize::try_from(cpus).unwrap_or(usize::MAX))
        .clamp(1, host.clamp(1, MAX_CPUS))
}

enum NetworkDevice<'a> {
    None,
    Nat(&'a [Publish]),
    Tap(&'a network::Attachment),
}

/// What the VMM runs (see [`guardian_arguments`]).
struct Vm<'a> {
    state: &'a StateDir,
    kernel: PathBuf,
    memory_mib: u64,
    cpus: usize,
    network: NetworkDevice<'a>,
    /// The share's `virtiofsd`'s socket, with directory binds.
    share: Option<PathBuf>,
}

/// Adds the guardian's arguments for the VM of `vmm` to `command`, mounting the share and packing
/// the payload first: the VMM's daemons (see `guardian::guard_vm`) and its command. Returns the
/// guest RAM, in MiB.
pub fn guardian_arguments(
    vmm: Vmm,
    command: &mut Command,
    state: &StateDir,
    archive: File,
    binds: &[Bind],
    plan: &Plan,
    attachment: Option<&network::Attachment>,
) -> Result<u64> {
    // TODO: serve binds live, and file binds through the share too: they are copies in the root
    // archive.
    let virtiofsd = std::env::var_os("LITEBOX_VIRTIOFSD").unwrap_or_else(|| VIRTIOFSD.into());
    let kernel = program("LITEBOX_VM_KERNEL", KERNEL);
    if !kernel.is_file() {
        return Err(internal(format!(
            "the VM kernel {} does not exist",
            kernel.display()
        )));
    }
    let runner = program("LITEBOX_VM_RUNNER", RUNNER);
    let mut policy = policy(plan);
    let network = match attachment {
        Some(link) => {
            policy.push_str("publish tcp *\npublish udp *\n");
            NetworkDevice::Tap(link)
        }
        None if plan.publish.is_empty()
            && plan.egress == Egress::default()
            && plan.ingress == Ingress::default() =>
        {
            NetworkDevice::None
        }
        None => NetworkDevice::Nat(&plan.publish),
    };
    let kernel_binds = if binds.is_empty() {
        Vec::new()
    } else {
        share::mount(state, binds)?
    };
    let payload_size = pack_payload(
        state,
        archive,
        &runner,
        policy.as_bytes(),
        &kernel_binds,
        attachment.map(|a| a.network.as_bytes()),
    )?;
    let host_cpus = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let vm = Vm {
        state,
        kernel,
        // TODO: count a pod's application containers' roots, which the guest unpacks into its RAM
        // after the boot, or serve them from their images instead (see the guest service's
        // `setup`).
        memory_mib: memory_mib(plan.resources.memory, payload_size),
        cpus: cpus(plan.resources.cpus, host_cpus),
        network,
        share: (!binds.is_empty()).then(|| state.device_socket("virtiofs")),
    };
    command.env("PATH", search_path()?);
    match vmm {
        Vmm::Qemu => qemu::daemons(command, &vm),
        Vmm::CloudHypervisor => cloud_hypervisor::daemons(command, &vm),
    }
    if let Some(socket) = &vm.share {
        command
            .arg("listen")
            .arg(socket)
            .arg(&virtiofsd)
            .arg(format!("--fd={LISTENER_FD}"))
            .arg("--shared-dir")
            .arg(state.share())
            .args(["--sandbox=none", "--log-level=error", "--"]);
    }
    match vmm {
        Vmm::Qemu => qemu::command(command, &vm),
        Vmm::CloudHypervisor => cloud_hypervisor::command(command, &vm),
    }
    Ok(vm.memory_mib)
}

/// The payload's `policy` (see `litebox_broker_vm_kernel`'s docs), one rule per line.
fn policy(plan: &Plan) -> String {
    let mut policy = String::new();
    for (protocol, destinations) in [("tcp", &plan.egress.tcp), ("udp", &plan.egress.udp)] {
        for destination in destinations {
            writeln!(policy, "egress {protocol} {destination}").expect("a `String` takes it");
        }
    }
    for rule in &plan.publish {
        let (protocol, port) = (rule.protocol, rule.guest_port);
        writeln!(policy, "publish {protocol} {port}").expect("a `String` takes it");
    }
    for (protocol, sources) in [("tcp", &plan.ingress.tcp), ("udp", &plan.ingress.udp)] {
        for source in sources {
            writeln!(policy, "ingress {protocol} {source}").expect("a `String` takes it");
        }
    }
    if let Some(port) = plan.interception.outbound {
        writeln!(policy, "intercept outbound {port}").expect("a `String` takes it");
    }
    if let Some(port) = plan.interception.inbound {
        writeln!(policy, "intercept inbound {port}").expect("a `String` takes it");
        for excluded in &plan.interception.inbound_excluded {
            writeln!(policy, "intercept exclude {excluded}").expect("a `String` takes it");
        }
    }
    policy
}

/// Adds to the payload's `binds` (see `litebox_broker_vm_kernel`'s docs) the `directory` of the
/// share `tag` at `destination`: each field ended by a NUL, which no path holds.
fn add_bind(binds: &mut Vec<u8>, tag: &str, directory: &str, destination: &str, writable: bool) {
    let mode = if writable { "rw" } else { "ro" };
    for field in [tag, directory, destination, mode] {
        binds.extend(field.as_bytes());
        binds.push(0);
    }
}

/// The guest RAM, in MiB, for the memory limit `limit` and a payload of `payload` bytes.
fn memory_mib(limit: Option<u64>, payload: u64) -> u64 {
    let mib = |bytes: u64| bytes.div_ceil(1 << 20);
    let memory = limit
        .map_or(DEFAULT_MEMORY_MIB, |limit| {
            mib(limit).saturating_add(OVERHEAD_MEMORY_MIB)
        })
        .saturating_add(mib(payload));
    if memory > MAX_MEMORY_MIB {
        log::warn!(
            "the VM's memory, {memory} MiB, is cut to {MAX_MEMORY_MIB} MiB, the most its kernel \
             uses"
        );
    }
    memory.min(MAX_MEMORY_MIB)
}

/// Packs the payload of `state`, with `policy` and `binds`, and removes the root archive, read from
/// `archive`. Returns the payload's size.
fn pack_payload(
    state: &StateDir,
    mut archive: File,
    runner: &Path,
    policy: &[u8],
    binds: &[u8],
    network: Option<&[u8]>,
) -> Result<u64> {
    let path = state.payload();
    let failed = |error: io::Error| internal(format!("cannot write {}: {error}", path.display()));
    let unreadable = |source: &Path, error: io::Error| {
        internal(format!("cannot read {}: {error}", source.display()))
    };
    let runner_file = File::open(runner).map_err(|error| unreadable(runner, error))?;
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|error| unreadable(&state.archive(), error))?;
    // Never through a symlink (an earlier container's broker user may have owned the directory),
    // and the daemon's alone, whatever the umask, until `grant_read`.
    let payload = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(failed)?;
    // The VMM opens it by path.
    super::grant_read(state, &payload).map_err(failed)?;
    let mut writer = BufWriter::new(payload);
    for (name, file, source) in [
        ("linux-runner.elf", runner_file, runner.to_owned()),
        ("rootfs.tar", archive, state.archive()),
    ] {
        let size = file
            .metadata()
            .map_err(|error| unreadable(&source, error))?
            .len();
        append_file(&mut writer, name, Box::new(file), size).map_err(failed)?;
    }
    for (name, content) in [("policy", policy), ("binds", binds)]
        .into_iter()
        .chain(network.map(|text| ("network", text)))
    {
        let size = u64::try_from(content.len()).expect("small");
        append_file(&mut writer, name, Box::new(content), size).map_err(failed)?;
    }
    let file = finish(writer).map_err(failed)?;
    if let Err(error) = std::fs::remove_file(state.archive()) {
        log::warn!("cannot remove the packed root archive: {error}");
    }
    Ok(file.metadata().map_err(failed)?.len())
}

/// Appends the regular file `name` with `size` bytes of `content` to the payload `writer`.
fn append_file(
    writer: &mut impl io::Write,
    name: &str,
    content: Box<dyn Read + '_>,
    size: u64,
) -> io::Result<()> {
    let mut entry = EntryBuilder::new_gnu();
    entry.path(name).entry_type(EntryType::Regular);
    append(writer, &mut entry, 0o644, content, size)
}

#[cfg(test)]
mod tests {
    use litebox_guest_service_protocol::ContainerId;
    use std::fs::File;
    use std::io::Write as _;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use super::{
        MAX_CPUS, MAX_MEMORY_MIB, StateDir, add_bind, cpus, memory_mib, pack_payload, policy,
    };

    /// A state directory below `root`, the runner, and an archive written there, open.
    fn packing(root: &Path) -> (StateDir, std::path::PathBuf, File) {
        let state = StateDir::at(root.join("state"), "ns", ContainerId::new("c").unwrap());
        std::fs::create_dir_all(&state.path).unwrap();
        let runner = root.join("runner");
        std::fs::write(&runner, "RUNNER").unwrap();
        let mut archive = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(state.archive())
            .unwrap();
        archive.write_all(b"archive").unwrap();
        (state, runner, archive)
    }

    /// The broker's user owns the directory: it may link the archive's path to a file only root
    /// may read, which root's packing must not take.
    #[test]
    fn the_payload_holds_the_archive_written_whatever_its_path_names_since() {
        let dir = tempfile::tempdir().unwrap();
        let (state, runner, archive) = packing(dir.path());
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "secret").unwrap();
        std::fs::remove_file(state.archive()).unwrap();
        std::os::unix::fs::symlink(&secret, state.archive()).unwrap();
        pack_payload(&state, archive, &runner, b"", b"", None).unwrap();
        let payload = std::fs::read(state.payload()).unwrap();
        let holds = |bytes: &[u8]| payload.windows(bytes.len()).any(|window| window == bytes);
        assert!(holds(b"archive") && holds(b"RUNNER") && !holds(b"secret"));
        let mode = std::fs::metadata(state.payload()).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// Nor may root's packing write through a link at the payload's path.
    #[test]
    fn a_payload_path_that_exists_fails_the_packing_and_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (state, runner, archive) = packing(dir.path());
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "victim").unwrap();
        std::os::unix::fs::symlink(&victim, state.payload()).unwrap();
        assert!(pack_payload(&state, archive, &runner, b"", b"", None).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");
    }

    /// As `litebox_broker_vm_kernel`'s `share::parse` reads them: any name but NUL's.
    #[test]
    fn binds_hold_spaces_and_line_breaks() {
        let mut binds = Vec::new();
        add_bind(&mut binds, "a", "/", "/mnt/all", false);
        add_bind(&mut binds, "b", "/team data", "/a\nb", true);
        assert_eq!(binds, b"a\0/\0/mnt/all\0ro\0b\0/team data\0/a\nb\0rw\0");
    }

    #[test]
    fn the_memory_is_the_limit_the_vms_own_and_the_payload_within_the_kernels_reach() {
        assert_eq!(memory_mib(None, 3 << 20), 2051);
        assert_eq!(memory_mib(Some((512 << 20) + 1), 1), 642);
        assert_eq!(memory_mib(Some(1), 0), 129);
        assert_eq!(memory_mib(Some(8 << 30), 0), 8320);
        assert_eq!(memory_mib(Some(1 << 40), 0), MAX_MEMORY_MIB);
    }

    #[test]
    fn the_cpus_are_the_quotas_within_the_hosts_and_the_kernels() {
        assert_eq!(cpus(None, 8), 1);
        assert_eq!(cpus(Some(0), 8), 1);
        assert_eq!(cpus(Some(2), 8), 2);
        assert_eq!(cpus(Some(16), 8), 8);
        assert_eq!(cpus(Some(u32::MAX), 128), MAX_CPUS);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn more_published_ports_than_passt_takes_are_refused() {
        let publish: Vec<String> = (1..=super::cloud_hypervisor::MAX_PASST_RULES + 1)
            .map(|port| format!("127.0.0.1:{port}:{port}"))
            .collect();
        let spec: oci_spec::runtime::Spec = serde_json::from_value(serde_json::json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs"},
            "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
            "annotations": {"io.litebox.publish.tcp": publish.join(",")},
        }))
        .unwrap();
        let plan = crate::spec::plan(&spec).unwrap();
        let error = super::check(crate::Vmm::CloudHypervisor, &plan).unwrap_err();
        assert!(format!("{error:?}").contains("passt"), "{error:?}");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn more_egress_destinations_than_the_broker_takes_are_refused() {
        let destinations: Vec<String> = (1..=super::MAX_DESTINATION_RULES + 1)
            .map(|port| format!("10.1.0.0/16:{port}"))
            .collect();
        let spec: oci_spec::runtime::Spec = serde_json::from_value(serde_json::json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs"},
            "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
            "annotations": {"io.litebox.egress.udp": destinations.join(",")},
        }))
        .unwrap();
        let plan = crate::spec::plan(&spec).unwrap();
        let error = super::check(crate::Vmm::Qemu, &plan).unwrap_err();
        assert!(
            format!("{error:?}").contains("io.litebox.egress.udp"),
            "{error:?}"
        );
    }

    #[test]
    fn the_network_annotations_are_the_kernels_policy() {
        let spec: oci_spec::runtime::Spec = serde_json::from_value(serde_json::json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs"},
            "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
            "annotations": {
                "io.litebox.egress.tcp": "10.1.0.0/16:80-81,0.0.0.0/0:443",
                "io.litebox.egress.udp": "10.0.2.3/32:53",
                "io.litebox.publish.udp": "5353:53",
                "io.litebox.ingress.udp": "10.0.0.0/8",
                "io.litebox.intercept.outbound": "15001",
            },
        }))
        .unwrap();
        let plan = crate::spec::plan(&spec).unwrap();
        assert_eq!(
            policy(&plan),
            "egress tcp 10.1.0.0/16:80-81\negress tcp 0.0.0.0/0:443\negress udp 10.0.2.3/32:53\n\
             publish udp 53\ningress udp 10.0.0.0/8\nintercept outbound 15001\n"
        );
    }
}
