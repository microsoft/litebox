// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Runs the shim daemon as containerd does, against a fake containerd event service, with the
//! real broker and guest service, on each backend: `userland::<test>`; and, ignored by default,
//! `vm::<test>`, in QEMU with `vhost-device-vsock` (`VHOST_DEVICE_VSOCK`, else from `PATH`), and
//! `ch::<test>`, in Cloud Hypervisor (`CLOUD_HYPERVISOR`, else from `PATH`), with passt (`PASST`,
//! else as the shim finds it), both with `virtiofsd` (`VIRTIOFSD`, else as the shim finds it).

#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

#[path = "support/cargo.rs"]
mod cargo;
#[path = "support/common.rs"]
mod common;

use common::{EventLog, TIMEOUT, code, deadline, process, wait_until};
use containerd_shim::api::{
    CloseIORequest, ConnectRequest, CreateTaskRequest, DeleteRequest, DeleteResponse,
    ExecProcessRequest, KillRequest, ResizePtyRequest, ShutdownRequest, StartRequest, StateRequest,
    Status, WaitRequest,
};
use containerd_shim::protos::protobuf::well_known_types::any::Any;
use containerd_shim::protos::protobuf::{Message, MessageField};
use containerd_shim::protos::shim_sync::{Client, TaskClient, create_events};
use containerd_shim::protos::ttrpc::{self, Code, Server, context};
use containerd_shim::protos::types::empty::Empty;
use containerd_shim::protos::types::introspection::RuntimeInfo;
use containerd_shim::protos::types::mount::Mount;
use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};

const NAMESPACE: &str = "litebox-test";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Userland,
    /// In QEMU.
    Vm,
    CloudHypervisor,
}

impl Backend {
    /// The backend's shim, as containerd finds it by the runtime's name.
    fn shim(self) -> &'static str {
        match self {
            Self::Userland => env!("CARGO_BIN_EXE_containerd-shim-litebox-v1"),
            Self::Vm => env!("CARGO_BIN_EXE_containerd-shim-litebox-vm-v1"),
            Self::CloudHypervisor => env!("CARGO_BIN_EXE_containerd-shim-litebox-ch-v1"),
        }
    }

    /// The program that the shim starts the broker with, through a link that a test can remove.
    fn broker_program(self) -> &'static str {
        match self {
            Self::Userland => "litebox-broker-userland",
            Self::Vm | Self::CloudHypervisor => "litebox_runner_vm_kernel",
        }
    }
}

/// Defines each test `test(backend)` once per backend, as `userland::test`, `vm::test` and
/// `ch::test`; each of `one vmm`, which does not depend on the VMM, only as `userland::test` and
/// `vm::test`.
macro_rules! on_both_backends {
    (
        $($test:ident),* $(,)?;
        one vmm: $($one_vmm:ident),* $(,)?;
        privileged: $($privileged:ident),* $(,)?;
        as root: $($root:ident),* $(,)?;
        vm only: $($vm_only:ident),* $(,)?;
        vm only as root: $($vm_root:ident),* $(,)?
    ) => {
        mod userland {
            $(
                #[test]
                fn $test() {
                    super::$test(super::Backend::Userland);
                }
            )*
            $(
                #[test]
                fn $one_vmm() {
                    super::$one_vmm(super::Backend::Userland);
                }
            )*
            $(
                #[test]
                #[ignore = "needs mount privilege; CI runs it under `unshare -rm`"]
                fn $privileged() {
                    super::$privileged(super::Backend::Userland);
                }
            )*
            $(
                #[test]
                #[ignore = "needs root; CI runs it under `unshare --map-auto -rm`"]
                fn $root() {
                    super::$root(super::Backend::Userland);
                }
            )*
        }
        mod vm {
            $(
                #[test]
                #[ignore = "boots QEMU; CI runs it in the QEMU job"]
                fn $test() {
                    super::$test(super::Backend::Vm);
                }
            )*
            $(
                #[test]
                #[ignore = "boots QEMU; CI runs it in the QEMU job"]
                fn $one_vmm() {
                    super::$one_vmm(super::Backend::Vm);
                }
            )*
            $(
                #[test]
                #[ignore = "boots QEMU, and needs mount privilege; CI runs it in the QEMU job under \
                            `unshare -rm`"]
                fn $privileged() {
                    super::$privileged(super::Backend::Vm);
                }
            )*
            $(
                #[test]
                #[ignore = "boots QEMU, and needs root; CI runs it in the QEMU job under \
                            `unshare --map-auto -rm`"]
                fn $root() {
                    super::$root(super::Backend::Vm);
                }
            )*
            $(
                #[test]
                #[ignore = "boots QEMU; CI runs it in the QEMU job"]
                fn $vm_only() {
                    super::$vm_only();
                }
            )*
            $(
                #[test]
                #[ignore = "boots QEMU, and needs root and users other than root; CI runs it in the \
                            QEMU job under `unshare --map-auto -rm`"]
                fn $vm_root() {
                    super::$vm_root(super::Backend::Vm);
                }
            )*
        }
        mod ch {
            $(
                #[test]
                #[ignore = "boots Cloud Hypervisor; CI runs it in the VMM job"]
                fn $test() {
                    super::$test(super::Backend::CloudHypervisor);
                }
            )*
            $(
                #[test]
                #[ignore = "boots Cloud Hypervisor, and needs mount privilege; CI runs it in the VMM \
                            job under `unshare -rm`"]
                fn $privileged() {
                    super::$privileged(super::Backend::CloudHypervisor);
                }
            )*
            $(
                #[test]
                #[ignore = "boots Cloud Hypervisor, and needs root; CI runs it in the VMM job under \
                            `unshare --map-auto -rm`"]
                fn $root() {
                    super::$root(super::Backend::CloudHypervisor);
                }
            )*
            $(
                #[test]
                #[ignore = "boots Cloud Hypervisor, and needs root and users other than root; CI \
                            runs it in the VMM job under `unshare --map-auto -rm`"]
                fn $vm_root() {
                    super::$vm_root(super::Backend::CloudHypervisor);
                }
            )*
        }
    };
}

on_both_backends! {
    a_container_runs_and_reports_its_exit,
    the_broker_group_dies_with_the_daemon,
    the_systemd_scope_contains_the_broker_but_not_the_daemon,
    sigterm_ends_the_daemon_with_a_running_container,
    a_container_with_a_small_memory_limit_runs,
    the_guest_reaches_the_namespace_s_loopback_as_far_as_egress_rules_allow,
    udp_datagrams_longer_than_a_frame_cross_whole,
    a_published_port_reaches_a_guest_server,
    a_published_udp_port_reaches_a_guest_server,
    a_publish_port_that_cannot_be_bound_fails_create,
    refused_or_unsupported_specs_and_annotations_fail_create;
    one vmm: execs_take_input_and_their_output_comes_before_their_exit,
    a_reader_of_the_output_may_start_after_the_exit,
    an_exec_s_output_ends_once_idle_or_at_its_delete,
    an_exec_s_delete_closes_its_unread_output,
    a_terminal_init_takes_a_resize_before_start,
    terminals_take_input_resizes_and_interrupts,
    a_terminal_whose_input_ends_before_start_starts,
    kills_reach_their_process,
    the_init_is_the_first_process_of_a_pid_namespace_of_its_own,
    an_exec_process_signals_the_init_as_process_1,
    a_container_s_processes_see_only_its_root_file_system,
    without_mount_privilege_root_file_system_mounts_fail_create,
    a_created_container_is_deleted_with_its_broker,
    hooks_run_on_the_host_with_the_state,
    a_logging_program_gets_the_output,
    the_delete_action_finishes_a_delete_cut_short,
    a_cleanup_that_outlasts_the_delete_action_goes_on,
    a_broker_that_dies_before_start_stops_the_init,
    a_broker_that_dies_stops_created_execs_and_refuses_more,
    the_container_cannot_kill_the_guest_service,
    a_guest_service_that_does_not_answer_is_taken_for_dead,
    a_guest_service_that_does_not_answer_an_exec_is_taken_for_dead;
    privileged: with_mount_privilege_bind_and_overlay_mounts_are_read_then_unmounted,
        with_mount_privilege_a_pod_outlives_its_sandbox,
        with_mount_privilege_a_pod_s_application_container_runs_from_its_image,
        with_mount_privilege_a_pod_s_application_container_has_its_directory_binds,
        with_mount_privilege_a_pod_s_application_containers_share_a_writable_volume,
        with_mount_privilege_a_pod_s_application_containers_lock_a_volume_s_files,
        with_mount_privilege_a_pod_s_application_containers_connect_through_a_volume,
        with_mount_privilege_binds_copy_files_and_serve_directories,
        with_mount_privilege_nested_binds_are_checked_as_served,
        with_mount_privilege_a_writable_directory_bind_takes_the_guest_s_writes,
        with_litebox_user_directories_made_in_a_writable_bind_are_that_user_s;
    as root: as_root_the_broker_joins_or_creates_the_container_s_network_namespace;
    vm only: a_dead_vsock_device_stops_the_broker, qemu_takes_the_cpu_quota_and_prefers_kvm,
        a_vm_that_boots_late_starts;
    vm only as root: with_litebox_user_the_vm_runs_as_that_user,
        as_root_a_vm_takes_back_a_state_directory_another_user_owns,
        as_root_a_pod_serves_its_own_ip_without_publishing_ports,
}

/// containerd runs a runtime type's shim by the type's name, and checks the name the shim reports.
#[test]
fn each_backends_shim_reports_its_runtime() {
    for (backend, runtime) in [
        (Backend::Userland, "io.containerd.litebox.v1"),
        (Backend::Vm, "io.containerd.litebox-vm.v1"),
        (Backend::CloudHypervisor, "io.containerd.litebox-ch.v1"),
    ] {
        let output = Command::new(backend.shim()).arg("-info").output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let info = RuntimeInfo::parse_from_bytes(&output.stdout).unwrap();
        assert_eq!(info.name, runtime);
    }
}

#[test]
fn the_mount_helper_inherits_the_bundle_lock_on_stdin() {
    let bundle = tempfile::tempdir().unwrap();
    let lock = File::open(bundle.path()).unwrap();
    lock.lock().unwrap();
    // No mounts, so checking the lock needs no mount privilege.
    let mount = |stdin: File| {
        Command::new(Backend::Userland.shim())
            .arg("__litebox-mount")
            .arg(bundle.path().join("rootfs"))
            .arg("[]")
            .stdin(stdin)
            .output()
            .unwrap()
    };
    let inherited = mount(lock.try_clone().unwrap());
    assert!(inherited.status.success(), "{inherited:?}");
    // A separate open of the same directory does not share the lock.
    let reopened = mount(File::open(bundle.path()).unwrap());
    assert!(!reopened.status.success(), "{reopened:?}");
    let missing = mount(File::open("/dev/null").unwrap());
    assert!(!missing.status.success(), "{missing:?}");
}

#[test]
fn only_the_guardian_takes_the_lifeline_on_stdin() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let (mut daemon, guardian) = UnixStream::pair().unwrap();
    let output = Command::new(Backend::Userland.shim())
        .args(["__litebox-guardian", "/tmp", "plain", "sh", "-c"])
        .arg("test /proc/self/fd/0 -ef /dev/null && echo $$")
        .stdin(OwnedFd::from(guardian))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut pid = [0; 4];
    daemon.read_exact(&mut pid).unwrap();
    assert_eq!(
        output.stdout,
        format!("{}\n", u32::from_le_bytes(pid)).as_bytes()
    );
}

/// A shim daemon serving the container `c` on `backend`, whose image holds the guest as
/// `/usr/bin/guest`, `/bin -> usr/bin`, `/usr/bin/sh -> /bin/guest`, and an `/etc/passwd`.
struct Shim {
    backend: Backend,
    dir: tempfile::TempDir,
    daemon: Child,
    client: TaskClient,
    events: Arc<EventLog>,
    event_server: Server,
    bundle: PathBuf,
}

fn event_server(socket: &Path, events: Arc<EventLog>) -> Server {
    let mut server = Server::new()
        .bind(&format!("unix://{}", socket.display()))
        .unwrap()
        .register_service(create_events(events));
    server.start().unwrap();
    server
}

impl Shim {
    fn launch(backend: Backend, process: &serde_json::Value) -> Self {
        Self::launch_as(backend, process, &[], 0)
    }

    /// [`Self::launch`], with the daemon's environment variables `env` added, and its umask
    /// `umask`.
    fn launch_as(
        backend: Backend,
        process: &serde_json::Value,
        env: &[(&str, &str)],
        umask: u32,
    ) -> Self {
        let dir = tempfile::Builder::new().prefix("lbx").tempdir().unwrap();
        let (guest_service, built_program, built_runner) =
            cargo::build_programs(backend, &dir.path().join("programs"));
        // Through a link, which a test can remove.
        let program = dir.path().join(backend.broker_program());
        std::os::unix::fs::symlink(built_program, &program).unwrap();
        let bundle = dir.path().join("c");
        let rootfs = bundle.join("rootfs");
        for directory in ["usr/bin", "usr/lib", "etc", "data"] {
            std::fs::create_dir_all(rootfs.join(directory)).unwrap();
        }
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guest.c");
        let status = Command::new("cc")
            .args(["-static", "-O1", "-o"])
            .arg(rootfs.join("usr/bin/guest"))
            .arg(&source)
            .status()
            .expect("the shim tests need a C compiler, `cc`");
        assert!(status.success());
        std::os::unix::fs::symlink("usr/bin", rootfs.join("bin")).unwrap();
        std::os::unix::fs::symlink("/bin/guest", rootfs.join("usr/bin/sh")).unwrap();
        std::fs::write(
            rootfs.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/x\n",
        )
        .unwrap();
        let config = serde_json::json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs"},
            "process": process,
            "mounts": [
                {"destination": "/proc", "type": "proc", "source": "proc"},
                {"destination": "/run", "type": "tmpfs", "source": "tmpfs"},
            ],
            // The daemon's network, as `ctr run --net-host` asks.
            "linux": {"namespaces": [{"type": "pid"}, {"type": "mount"}]},
        });
        std::fs::write(bundle.join("config.json"), config.to_string()).unwrap();
        let events = Arc::new(EventLog::new(NAMESPACE));
        let event_socket = dir.path().join("events.sock");
        let event_server = event_server(&event_socket, events.clone());
        // Like containerd, run the daemon in a directory with its `log`.
        let work = dir.path().join("shim");
        std::fs::create_dir(&work).unwrap();
        File::create(work.join("log")).unwrap();
        let socket = dir.path().join("shim.sock");
        let address = format!("unix://{}", socket.display());
        let mut daemon = shim_command(backend);
        match backend {
            Backend::Userland => daemon
                .env("LITEBOX_BROKER", program)
                .env("LITEBOX_RUNNER", built_runner),
            Backend::Vm | Backend::CloudHypervisor => {
                for (variable, shims) in [
                    ("VIRTIOFSD", "LITEBOX_VIRTIOFSD"),
                    ("CLOUD_HYPERVISOR", "LITEBOX_CLOUD_HYPERVISOR"),
                    ("PASST", "LITEBOX_PASST"),
                ] {
                    if let Some(value) = std::env::var_os(variable) {
                        daemon.env(shims, value);
                    }
                }
                daemon
                    .env("LITEBOX_VM_KERNEL", program)
                    .env("LITEBOX_VM_RUNNER", built_runner)
                    .env(
                        "LITEBOX_VHOST_DEVICE_VSOCK",
                        std::env::var_os("VHOST_DEVICE_VSOCK")
                            .unwrap_or_else(|| "vhost-device-vsock".into()),
                    )
            }
        };
        let daemon = daemon
            .args(["-socket", &address])
            .current_dir(&work)
            .env("TTRPC_ADDRESS", &event_socket)
            .env("LITEBOX_GUEST_SERVICE", guest_service)
            .env("LITEBOX_SHIM_STATE_ROOT", dir.path().join("state"))
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(dir.path().join("stderr")).unwrap());
        // A killed test drops no `Shim`: its daemon dies with the test's thread instead.
        let me = rustix::process::getpid();
        let die_with_test = move || {
            rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
            // The test may have died before the death signal was armed.
            if rustix::process::getppid() != Some(me) {
                return Err(rustix::io::Errno::SRCH.into());
            }
            Ok(())
        };
        // SAFETY: the hook only calls prctl and getppid, without allocating or taking locks.
        unsafe { daemon.pre_exec(die_with_test) };
        // The daemon inherits it; even the most permissive must leave its socket its own.
        let umask = rustix::process::umask(rustix::fs::Mode::from_raw_mode(umask));
        let daemon = daemon.spawn().unwrap();
        rustix::process::umask(umask);
        // The daemon's socket exists before it listens.
        let mut connection = None;
        wait_until("the shim daemon did not listen", || {
            connection = Client::connect(&address).ok();
            connection.is_some()
        });
        assert_eq!(socket.metadata().unwrap().mode() & 0o077, 0);
        let client = TaskClient::new(connection.expect("connected"));
        Self {
            backend,
            dir,
            daemon,
            client,
            events,
            event_server,
            bundle,
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).to_str().unwrap().to_owned()
    }

    fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state").join(NAMESPACE).join("c")
    }

    /// Changes the container's spec before `Create`.
    fn configure(&self, change: impl FnOnce(&mut serde_json::Value)) {
        let config = self.bundle.join("config.json");
        let mut spec = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
        change(&mut spec);
        std::fs::write(&config, serde_json::to_string(&spec).unwrap()).unwrap();
    }

    fn output(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_default()
    }

    fn wait_output(&self, name: &str, text: &str) {
        wait_until(&format!("{name} never showed {text:?}"), || {
            self.output(name).contains(text)
        });
    }

    fn mkfifo(&self, name: &str) -> String {
        let path = self.path(name);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        path
    }

    /// `Create`, with stdout in `c.out` and stderr in `logs/c.err`, in a missing directory, and
    /// the request's other fields as `change` sets them.
    fn create_by(&self, change: impl FnOnce(&mut CreateTaskRequest)) -> ttrpc::Result<u32> {
        let mut request = CreateTaskRequest {
            id: "c".to_owned(),
            bundle: self.bundle.to_str().unwrap().to_owned(),
            stdout: format!("file://{}", self.path("c.out")),
            stderr: format!("file://{}", self.path("logs/c.err")),
            ..Default::default()
        };
        change(&mut request);
        self.client
            .create(deadline(), &request)
            .map(|response| response.pid)
    }

    fn create_with(&self, stdin: &str, terminal: bool) -> ttrpc::Result<u32> {
        self.create_by(|request| {
            stdin.clone_into(&mut request.stdin);
            request.terminal = terminal;
        })
    }

    fn create(&self) -> ttrpc::Result<u32> {
        self.create_with("", false)
    }

    fn start(&self, exec_id: &str) -> ttrpc::Result<u32> {
        let request = StartRequest {
            id: "c".to_owned(),
            exec_id: exec_id.to_owned(),
            ..Default::default()
        };
        self.client
            .start(deadline(), &request)
            .map(|response| response.pid)
    }

    /// `Exec` of `args`, with stdout in `<exec_id>.out`.
    fn exec(
        &self,
        exec_id: &str,
        args: &[&str],
        stdin: &str,
        terminal: bool,
    ) -> ttrpc::Result<Empty> {
        let request = ExecProcessRequest {
            stdin: stdin.to_owned(),
            stdout: format!("file://{}", self.path(&format!("{exec_id}.out"))),
            terminal,
            ..exec_request(exec_id, args)
        };
        self.client.exec(deadline(), &request)
    }

    /// Runs the exec process `exec_id` to its end; returns its status and output.
    fn run(&self, exec_id: &str, args: &[&str]) -> (u32, String) {
        self.exec(exec_id, args, "", false).unwrap();
        self.start(exec_id).unwrap();
        let status = self.wait(exec_id);
        self.delete(exec_id).unwrap();
        (status, self.output(&format!("{exec_id}.out")))
    }

    /// Starts the exec process `exec_id` of `args`, with stdout to the new FIFO `<exec_id>.out`
    /// as a plain path; returns the FIFO.
    fn start_to_fifo(&self, exec_id: &str, args: &[&str]) -> String {
        let fifo = self.mkfifo(&format!("{exec_id}.out"));
        let request = ExecProcessRequest {
            stdout: fifo.clone(),
            ..exec_request(exec_id, args)
        };
        self.client.exec(deadline(), &request).unwrap();
        self.start(exec_id).unwrap();
        fifo
    }

    fn wait(&self, exec_id: &str) -> u32 {
        let request = WaitRequest {
            id: "c".to_owned(),
            exec_id: exec_id.to_owned(),
            ..Default::default()
        };
        self.client.wait(deadline(), &request).unwrap().exit_status
    }

    fn close_stdin(&self, exec_id: &str) {
        let request = CloseIORequest {
            id: "c".to_owned(),
            exec_id: exec_id.to_owned(),
            stdin: true,
            ..Default::default()
        };
        self.client.close_io(deadline(), &request).unwrap();
    }

    /// The process's status and exit status.
    fn state(&self, exec_id: &str) -> (Status, u32) {
        let request = StateRequest {
            id: "c".to_owned(),
            exec_id: exec_id.to_owned(),
            ..Default::default()
        };
        let response = self.client.state(deadline(), &request).unwrap();
        (response.status.enum_value().unwrap(), response.exit_status)
    }

    fn kill(&self, exec_id: &str, signal: u32, all: bool) -> ttrpc::Result<Empty> {
        let request = KillRequest {
            id: "c".to_owned(),
            exec_id: exec_id.to_owned(),
            signal,
            all,
            ..Default::default()
        };
        self.client.kill(deadline(), &request)
    }

    fn resize(&self, exec_id: &str, width: u32, height: u32) {
        let request = ResizePtyRequest {
            id: "c".to_owned(),
            exec_id: exec_id.to_owned(),
            width,
            height,
            ..Default::default()
        };
        self.client.resize_pty(deadline(), &request).unwrap();
    }

    fn delete(&self, exec_id: &str) -> ttrpc::Result<u32> {
        let request = DeleteRequest {
            id: "c".to_owned(),
            exec_id: exec_id.to_owned(),
            ..Default::default()
        };
        self.client
            .delete(deadline(), &request)
            .map(|response| response.exit_status)
    }

    /// Runs the shim's `delete` action, as containerd does after the daemon died.
    fn delete_action(&self) -> u32 {
        self.delete_action_while(|_| {})
    }

    /// Runs the shim's `delete` action, calling `during` with its pid meanwhile.
    fn delete_action_while(&self, during: impl FnOnce(u32)) -> u32 {
        let delete = self.delete_action_command().spawn().unwrap();
        during(delete.id());
        let output = delete.wait_with_output().unwrap();
        // Nothing to unmount is no error, not even for an unprivileged action.
        assert!(!String::from_utf8_lossy(&output.stderr).contains("cannot unmount"));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        DeleteResponse::parse_from_bytes(&output.stdout)
            .unwrap()
            .exit_status
    }

    /// The shim's `delete` action, as containerd runs it, with its output piped.
    fn delete_action_command(&self) -> Command {
        self.delete_action_command_of("c")
    }

    /// [`Self::delete_action_command`] for the container `id`.
    fn delete_action_command_of(&self, id: &str) -> Command {
        let mut command = shim_command_of(self.backend, id);
        command
            .arg("-bundle")
            .arg(&self.bundle)
            .arg("delete")
            .current_dir(&self.bundle)
            .env("TTRPC_ADDRESS", self.path("events.sock"))
            .env("LITEBOX_SHIM_STATE_ROOT", self.dir.path().join("state"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Waits for `count` events and returns them.
    fn events(&self, count: usize) -> Vec<String> {
        self.events.wait_for(count)
    }

    fn shutdown(&self) {
        let request = ShutdownRequest {
            id: "c".to_owned(),
            ..Default::default()
        };
        self.client.shutdown(deadline(), &request).unwrap();
    }

    /// Deletes the container and goes on as [`Self::finish_deleted`].
    fn finish(&mut self, broker: u32) {
        self.delete("").unwrap();
        self.finish_deleted(broker);
    }

    /// Kills the init with `SIGKILL` and goes on as [`Self::finish`].
    fn kill_and_finish(&mut self, broker: u32) {
        self.kill("", 9, false).unwrap();
        assert_eq!(self.wait(""), 137);
        self.finish(broker);
    }

    /// Adds a `poststop` hook that writes its state to `poststop`.
    fn record_poststop(&self) {
        let hook = script(self, "hook", "cat > \"$1\"\n");
        let state = self.path("poststop");
        self.configure(|spec| {
            spec["hooks"] =
                serde_json::json!({"poststop": [{"path": hook, "args": ["hook", state]}]});
        });
    }

    /// Checks that the broker and the state directory are gone, and asks the daemon to exit, as
    /// containerd does.
    fn finish_deleted(&mut self, broker: u32) {
        assert!(is_gone(broker));
        assert!(!self.state_dir().exists());
        self.shutdown();
        wait_until("the daemon did not exit", || {
            self.daemon.try_wait().unwrap().is_some()
        });
    }
}

impl Drop for Shim {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        if std::thread::panicking() || std::env::var_os("LBX_SHOW").is_some() {
            eprintln!("daemon stderr:\n{}", self.output("stderr"));
            eprintln!("shim log:\n{}", self.output("shim/log"));
        }
    }
}

/// `backend`'s shim command, with the flags that containerd always passes.
fn shim_command(backend: Backend) -> Command {
    shim_command_of(backend, "c")
}

/// [`shim_command`] for the container `id`.
fn shim_command_of(backend: Backend, id: &str) -> Command {
    let mut command = Command::new(backend.shim());
    let address = "/run/containerd/containerd.sock";
    command.args(["-namespace", NAMESPACE, "-id", id, "-address", address]);
    command
}

/// An `Exec` request of `args`, without I/O.
fn exec_request(exec_id: &str, args: &[&str]) -> ExecProcessRequest {
    ExecProcessRequest {
        id: "c".to_owned(),
        exec_id: exec_id.to_owned(),
        spec: MessageField::some(Any {
            value: process(args).to_string().into_bytes(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The fields of `/proc/<pid>/stat` after the command name: `state ppid pgrp ...`.
fn stat_fields(pid: u32) -> Option<Vec<String>> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(") ")?;
    Some(rest.split(' ').map(str::to_owned).collect())
}

/// Whether the process `pid` is gone: reaped, or a zombie.
fn is_gone(pid: u32) -> bool {
    stat_fields(pid).is_none_or(|fields| fields[0] == "Z")
}

/// The live processes whose `/proc/<pid>/stat` field `index` (after the command name) is `value`.
fn processes_with(index: usize, value: u32) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            stat_fields(*pid)
                .is_some_and(|fields| fields[index] == value.to_string() && fields[0] != "Z")
        })
        .collect()
}

/// The live processes of the process group of `pid`, the broker's: the guardian, the broker and
/// its runners; or the guardian, vhost-device-vsock and QEMU.
fn group_members(pid: u32) -> impl Fn() -> usize {
    let group = stat_fields(pid).unwrap()[2].parse().unwrap();
    move || processes_with(2, group).len()
}

fn a_container_runs_and_reports_its_exit(backend: Backend) {
    let mut init = process(&["sh", "exit", "3"]);
    init["cwd"] = "/bin/../new".into();
    init["env"] = serde_json::json!(["PATH=/first:/bin"]);
    let mut shim = Shim::launch(backend, &init);
    // Nobody may execute it, not even root: the search goes on.
    let first = shim.bundle.join("rootfs/first");
    std::fs::create_dir(&first).unwrap();
    std::fs::write(first.join("sh"), "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(first.join("sh"), std::fs::Permissions::from_mode(0o644)).unwrap();
    shim.configure(|spec| {
        spec["annotations"] = serde_json::json!({"io.litebox.egress.tcp": "10.1.0.0/16:80-81"});
    });
    let pid = shim.create().unwrap();
    // The init's pid is the broker's, which allows the annotation's egress; or QEMU's, whose
    // payload does.
    let cmdline = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap();
    match backend {
        Backend::Userland => {
            assert!(cmdline.contains("litebox-broker-userland"), "{cmdline}");
            assert!(
                cmdline.contains("--allow-tcp-destination\u{0}10.1.0.0/16:80-81\u{0}"),
                "{cmdline}"
            );
        }
        Backend::CloudHypervisor => {
            assert!(cmdline.contains("cloud-hypervisor"), "{cmdline}");
            assert!(cmdline.contains("--net\u{0}vhost_user=true"), "{cmdline}");
        }
        Backend::Vm => {
            assert!(cmdline.contains("qemu-system-x86_64"), "{cmdline}");
            assert!(cmdline.contains("virtio-net-pci"), "{cmdline}");
            let payload = shim.state_dir().join("payload.tar");
            let policy = Command::new("tar")
                .arg("-xOf")
                .arg(payload)
                .arg("policy")
                .output()
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&policy.stdout),
                "egress tcp 10.1.0.0/16:80-81\n"
            );
        }
    }
    assert_eq!(shim.start("").unwrap(), pid);
    assert_eq!(shim.wait(""), 3);
    // Through `/usr/bin/sh -> /bin/guest` and `/bin -> usr/bin`; as root, the guest user, whatever
    // the spec's user (until LiteBox has `setuid`); in the working directory, resolved as runc does;
    // with `HOME` from `/etc/passwd`.
    assert_eq!(
        shim.output("c.out"),
        "ids=0,0 cwd=/usr/new\nargv[0]=[sh]\nargv[1]=[exit]\nargv[2]=[3]\nenv=[PATH=/first:/bin]\nenv=[HOME=/root]\n"
    );
    assert_eq!(shim.output("logs/c.err"), "stderr\n");
    assert_eq!(code(&shim.kill("", 9, false).unwrap_err()), Code::NOT_FOUND);
    let late = shim.exec("e1", &["guest", "exit", "0"], "", false);
    assert_eq!(code(&late.unwrap_err()), Code::FAILED_PRECONDITION);
    shim.finish(pid);
    assert_eq!(
        shim.events(4),
        [
            "/tasks/create c",
            "/tasks/start c",
            "/tasks/exit c 3",
            "/tasks/delete c 3"
        ]
    );
}

fn a_published_port_reaches_a_guest_server(backend: Backend) {
    // Below every host's ephemeral range, so no other test's ephemeral bind takes it meanwhile;
    // one per backend, whose tests run at once.
    let port = match backend {
        Backend::Userland => 20880,
        Backend::Vm => 20882,
        Backend::CloudHypervisor => 20883,
    };
    let host = format!("127.0.0.1:{port}");
    let mut shim = Shim::launch(backend, &process(&["guest", "serve"]));
    let annotations = serde_json::json!({
        "io.litebox.publish.tcp": format!("{host}:80"),
        "io.litebox.ingress.tcp": "10.0.2.1/32", // The client, as the guest sees it.
    });
    shim.configure(|spec| spec["annotations"] = annotations);
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    shim.wait_output("c.out", "listening\n");
    let stream = std::net::TcpStream::connect(&host).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    assert_eq!(std::io::read_to_string(stream).unwrap(), "hello");
    assert_eq!(shim.wait(""), 0);
    shim.finish(pid);
}

/// A guest server on a published UDP port answers its host client, which no egress rule allows.
fn a_published_udp_port_reaches_a_guest_server(backend: Backend) {
    let port = match backend {
        Backend::Userland => 20884,
        Backend::Vm => 20885,
        Backend::CloudHypervisor => 20886,
    };
    let host = format!("127.0.0.1:{port}");
    let mut shim = Shim::launch(backend, &process(&["guest", "udp-serve"]));
    let annotations = serde_json::json!({
        "io.litebox.publish.udp": format!("{host}:53"),
        "io.litebox.ingress.udp": "10.0.2.1/32",
    });
    shim.configure(|spec| spec["annotations"] = annotations);
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    shim.wait_output("c.out", "listening\n");
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    client.send_to(b"query", &host).unwrap();
    let mut reply = [0; 8];
    let (size, from) = client.recv_from(&mut reply).unwrap();
    assert_eq!((&reply[..size], from.to_string()), (&b"query"[..], host));
    assert_eq!(shim.wait(""), 0);
    shim.finish(pid);
}

fn a_publish_port_that_cannot_be_bound_fails_create(backend: Backend) {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let publish = format!("{}:80", taken.local_addr().unwrap());
    shim.configure(|spec| {
        spec["annotations"] = serde_json::json!({"io.litebox.publish.tcp": publish});
    });
    assert!(shim.create().is_err());
}

/// In a network namespace of the container's own, a guest server is at the namespace's address
/// and port, and admits its clients by their own addresses.
#[test]
#[ignore = "needs root; CI runs it under `unshare --map-auto -rm`"]
fn as_root_guest_sockets_are_those_of_the_container_s_own_network_namespace() {
    let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "serve"]));
    shim.configure(|spec| {
        // As Docker and CRI set it: a deprivileged broker binds port 80 only with it.
        spec["linux"] = serde_json::json!({
            "namespaces": [{"type": "network"}],
            "sysctl": {"net.ipv4.ip_unprivileged_port_start": "0"},
        });
        spec["annotations"] = serde_json::json!({"io.litebox.ingress.tcp": "127.0.0.1/32"});
    });
    let broker = shim.create().unwrap();
    shim.start("").unwrap();
    shim.wait_output("c.out", "listening\n");
    let namespace = File::open(format!("/proc/{broker}/ns/net")).unwrap();
    let hello = std::thread::spawn(move || {
        move_into_link_name_space(namespace.as_fd(), Some(LinkNameSpaceType::Network)).unwrap();
        let stream = std::net::TcpStream::connect("127.0.0.1:80").unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        std::io::read_to_string(stream).unwrap()
    })
    .join()
    .unwrap();
    assert_eq!(hello, "hello");
    assert_eq!(shim.wait(""), 0);
    shim.finish(broker);
}

/// A veth pair stands in for a pod link. The gateway doesn't own its advertised address:
/// even a neighbor in the pod's /24 is reached through a permanent neighbor entry.
fn as_root_a_pod_serves_its_own_ip_without_publishing_ports(backend: Backend) {
    let namespace = || {
        let holder = Command::new("unshare")
            .args(["--net", "cat"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        wait_until("network namespace", || {
            std::fs::read_to_string(format!("/proc/{}/comm", holder.id())).unwrap() == "cat\n"
        });
        holder
    };
    let run = |pid: u32, script: &str| {
        assert!(
            Command::new("nsenter")
                .args(["-t", &pid.to_string(), "-n", "sh", "-ec", script])
                .status()
                .unwrap()
                .success(),
            "{script}"
        );
    };
    let mut pod = namespace();
    let mut gateway = namespace();
    run(
        pod.id(),
        &format!(
            "ip link add eth0 type veth peer name gw netns {}; \
         ip link set eth0 up; ip addr add 10.244.1.9/24 dev eth0 noprefixroute; \
         ip route add 169.254.1.1 dev eth0; ip route add default via 169.254.1.1 mtu 1450; \
         ip neigh add 169.254.1.1 lladdr 02:00:00:00:00:01 nud permanent dev eth0",
            gateway.id()
        ),
    );
    run(
        gateway.id(),
        "ip link set gw address 02:00:00:00:00:01 up; ip addr add 10.244.1.1/24 dev gw",
    );
    let mut shim = Shim::launch_as(
        backend,
        &process(&["guest", "serve"]),
        &[
            ("LITEBOX_USER", "4242:4243"),
            ("LITEBOX_PASST", "/no-passt"),
        ],
        0o022,
    );
    let path = format!("/proc/{}/ns/net", pod.id());
    shim.configure(|spec| {
        spec["linux"] = serde_json::json!({"namespaces": [{"type": "network", "path": path}]});
        spec["annotations"] = serde_json::json!({
            SANDBOX_ID: "c", "io.litebox.ingress.tcp": "10.244.1.1/32",
            "io.litebox.intercept.outbound": "15001", "io.litebox.intercept.inbound": "15006",
        });
    });
    // An existing CNI qdisc must survive a failed attachment.
    run(pod.id(), "tc qdisc add dev eth0 clsact");
    let error = shim.create().unwrap_err();
    assert!(
        error.to_string().contains("cannot add ingress qdisc"),
        "{error}"
    );
    run(
        pod.id(),
        "tc qdisc show dev eth0 | grep -q clsact; tc qdisc del dev eth0 clsact",
    );
    // A failure after attachment must leave the interface usable for a retry.
    let kernel = shim.path(backend.broker_program());
    let target = std::fs::read_link(&kernel).unwrap();
    std::fs::remove_file(&kernel).unwrap();
    let error = shim.create().unwrap_err();
    assert!(error.to_string().contains("VM kernel"), "{error}");
    std::os::unix::fs::symlink(target, kernel).unwrap();
    let check = r#"
        taps=$(ip -o link show type tun)
        qdiscs=$(tc qdisc show dev eth0)
        test -z "$taps"
        case "$qdiscs" in *ingress*) exit 1;; esac
        echo clean >> "$1"
    "#;
    shim.configure(|spec| {
        spec["hooks"] = serde_json::json!({
            "createRuntime": [{"path": "/bin/false"}],
            "poststop": [{"path": "/usr/bin/nsenter", "args": [
                "nsenter", "-t", pod.id().to_string(), "-n", "sh", "-ec", check, "sh", shim.path("poststop")
            ]}]
        });
    });
    let error = shim.create().unwrap_err();
    assert!(error.to_string().contains("createRuntime"), "{error}");
    assert_eq!(shim.output("poststop"), "clean\n");
    shim.configure(|spec| spec["hooks"]["createRuntime"] = serde_json::json!([]));
    let broker = shim.create().unwrap();
    run(pod.id(), "ip -o link show dev lbxtap | grep -q 'mtu 1500 '");
    shim.start("").unwrap();
    shim.wait_output("c.out", "listening\n");
    let connect = || {
        let net = File::open(format!("/proc/{}/ns/net", gateway.id())).unwrap();
        std::thread::spawn(move || {
            move_into_link_name_space(net.as_fd(), Some(LinkNameSpaceType::Network)).unwrap();
            let stream =
                std::net::TcpStream::connect_timeout(&"10.244.1.9:80".parse().unwrap(), TIMEOUT)
                    .unwrap();
            stream.set_read_timeout(Some(TIMEOUT)).unwrap();
            std::io::read_to_string(stream).unwrap()
        })
        .join()
        .unwrap()
    };
    // A sidecar in another mount view sees both original destinations. No egress is allowed.
    let bundle = application(&shim, "proxy", &["guest", "intercept"]);
    start_application(&shim, "proxy", &bundle);
    shim.wait_output("proxy.out", "listening\n");
    let (code, output) = shim.run("client", &["guest", "tcp", "192.0.2.1:443"]);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("tcp=[192.0.2.1:443]"), "{output}");
    assert_eq!(connect(), "10.244.1.9:80");
    let wait = WaitRequest {
        id: "proxy".into(),
        ..Default::default()
    };
    assert_eq!(shim.client.wait(deadline(), &wait).unwrap().exit_status, 0);
    let delete = DeleteRequest {
        id: wait.id,
        ..Default::default()
    };
    shim.client.delete(deadline(), &delete).unwrap();
    assert_eq!(connect(), "hello");
    assert_eq!(shim.wait(""), 0);
    assert!(shim.output("c.out").contains("accepted at 10.244.1.9:80"));
    shim.finish(broker);
    assert_eq!(shim.output("poststop"), "clean\nclean\n");
    pod.wait().unwrap();
    gateway.wait().unwrap();
}

/// A CRI pod's application container is on its sandbox's network, here a namespace of the
/// sandbox's own, where a bound `resolv.conf` keeps its loopback nameservers.
#[test]
#[ignore = "needs root; CI runs it under `unshare --map-auto -rm`"]
fn as_root_a_pod_s_application_container_is_on_its_sandbox_s_own_network() {
    let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "root", "wait"]));
    let resolv = shim.path("resolv");
    std::fs::write(&resolv, "nameserver 127.0.0.11\n").unwrap();
    shim.configure(|spec| {
        spec["linux"] = serde_json::json!({"namespaces": [{"type": "network"}]});
        spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"});
        spec["mounts"].as_array_mut().unwrap().push(
            serde_json::json!({"destination": "/etc/resolv.conf", "type": "bind", "source": resolv}),
        );
    });
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let later = application(&shim, "d", &["guest", "read", "/bin", "/etc/resolv.conf"]);
    // Its own spec has no network namespace, so it alone would be on the daemon's; the sandbox's
    // decides.
    let config = later.join("config.json");
    let mut spec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    spec["linux"] = serde_json::json!({"namespaces": [{"type": "pid"}, {"type": "mount"}]});
    std::fs::write(&config, spec.to_string()).unwrap();
    let create = CreateTaskRequest {
        id: "d".to_owned(),
        bundle: later.to_str().unwrap().to_owned(),
        stdout: format!("file://{}", shim.path("d.out")),
        ..Default::default()
    };
    assert_eq!(shim.client.create(deadline(), &create).unwrap().pid, pid);
    let start = StartRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    shim.client.start(deadline(), &start).unwrap();
    let wait = WaitRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    assert_eq!(shim.client.wait(deadline(), &wait).unwrap().exit_status, 0);
    let output = shim.output("d.out");
    assert!(
        output.lines().any(|line| line == "nameserver 127.0.0.11"),
        "{output}"
    );
    let delete = DeleteRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    shim.client.delete(deadline(), &delete).unwrap();
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

fn execs_take_input_and_their_output_comes_before_their_exit(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    // An exec ID can be used again once deleted, even while its input was open.
    shim.exec("e1", &["guest", "exit", "4"], &shim.mkfifo("in1"), false)
        .unwrap();
    assert_eq!(shim.start("e1").unwrap(), pid);
    assert_eq!(shim.wait("e1"), 4);
    shim.delete("e1").unwrap();
    let stdin = shim.mkfifo("in2");
    shim.exec("e1", &["guest", "cat"], &stdin, false).unwrap();
    shim.start("e1").unwrap();
    let mut input = std::fs::OpenOptions::new()
        .write(true)
        .open(&stdin)
        .unwrap();
    // Past the last poll of the first `e1`'s input.
    std::thread::sleep(Duration::from_millis(300));
    input.write_all(b"hello\n").unwrap();
    shim.close_stdin("e1");
    assert_eq!(shim.wait("e1"), 0);
    assert!(shim.output("e1.out").ends_with("line=[hello]\neof\n"));
    shim.delete("e1").unwrap();
    // The output reaches its host end before containerd learns of the exit.
    shim.exec("e2", &["guest", "lines", "20000"], "", false)
        .unwrap();
    shim.start("e2").unwrap();
    wait_until("no exit", || {
        shim.events(11).contains(&"/tasks/exit e2 0".to_owned())
    });
    assert!(shim.output("e2.out").ends_with("line 19999\n"));
    shim.delete("e2").unwrap();
    shim.kill("", 9, true).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
    assert_eq!(
        shim.events(13),
        [
            "/tasks/create c",
            "/tasks/start c",
            "/tasks/exec-added e1",
            "/tasks/exec-started e1",
            "/tasks/exit e1 4",
            "/tasks/exec-added e1",
            "/tasks/exec-started e1",
            "/tasks/exit e1 0",
            "/tasks/exec-added e2",
            "/tasks/exec-started e2",
            "/tasks/exit e2 0",
            "/tasks/exit c 137",
            "/tasks/delete c 137",
        ]
    );
}

fn a_reader_of_the_output_may_start_after_the_exit(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    // More than the FIFO and the guest service hold, from a child: the exec exits at once.
    let fifo = shim.start_to_fifo("e1", &["guest", "lines", "20000", "child"]);
    assert_eq!(shim.wait("e1"), 0);
    // Past the shim's 5 s without data.
    std::thread::sleep(Duration::from_secs(6));
    let output = std::fs::read_to_string(&fifo).unwrap();
    let lines: Vec<_> = (0..20_000).map(|line| format!("line {line}\n")).collect();
    assert!(output.ends_with(&lines.concat()), "{} bytes", output.len());
    shim.delete("e1").unwrap();
    shim.kill_and_finish(pid);
}

fn an_exec_s_output_ends_once_idle_or_at_its_delete(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let read = |fifo: String| {
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || sender.send(std::fs::read_to_string(fifo).unwrap()));
        receiver
    };
    // The execs exit at once; their children keep stdout: silent, or printing every second.
    let silent = read(shim.start_to_fifo("e1", &["guest", "hold", "0"]));
    let ticking = read(shim.start_to_fifo("e2", &["guest", "hold", "1"]));
    // Once the copier had no data for 5 s, which the exit's publication already waited.
    let silent = silent.recv_timeout(Duration::from_secs(12));
    assert!(silent.is_ok(), "e1's output did not end");
    assert_eq!(shim.wait("e1"), 0);
    assert_eq!(shim.wait("e2"), 0);
    // Recent periodic output must keep the stream open beyond another whole idle interval.
    assert!(
        matches!(
            ticking.recv_timeout(Duration::from_secs(6)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ),
        "e2's periodic output ended before Delete"
    );
    shim.delete("e2").unwrap();
    let ticks = ticking.recv_timeout(Duration::from_secs(10));
    assert!(ticks.expect("e2's output did not end").ends_with("tick\n"));
    shim.delete("e1").unwrap();
    shim.kill_and_finish(pid);
}

fn an_exec_s_delete_closes_its_unread_output(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    // The exec exits at once; its child fills the FIFO, which nobody reads.
    let fifo = shim.start_to_fifo("e1", &["guest", "lines", "50000", "child"]);
    assert_eq!(shim.wait("e1"), 0);
    let fds = format!("/proc/{}/fd", shim.daemon.id());
    let open = || {
        std::fs::read_dir(&fds).unwrap().any(|fd| {
            fd.and_then(|fd| std::fs::read_link(fd.path()))
                .is_ok_and(|target| target == Path::new(&fifo))
        })
    };
    assert!(open());
    shim.delete("e1").unwrap();
    // The shim's `DRAIN_TIMEOUT` (5 s), and a margin.
    let deleted = Instant::now();
    while open() && deleted.elapsed() < Duration::from_secs(8) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!open(), "the daemon still has e1's FIFO open");
    shim.kill_and_finish(pid);
}

fn a_terminal_init_takes_a_resize_before_start(backend: Backend) {
    let mut init = process(&["guest", "signals"]);
    init["terminal"] = true.into();
    let mut shim = Shim::launch(backend, &init);
    let pid = shim.create_with("", true).unwrap();
    shim.resize("", 123, 45);
    shim.start("").unwrap();
    shim.wait_output(
        "c.out",
        "tty=111 named=1 others=0 foreground=1 size=45x123\r\n",
    );
    shim.kill_and_finish(pid);
}

fn terminals_take_input_resizes_and_interrupts(backend: Backend) {
    let mut init = process(&["guest", "signals"]);
    init["terminal"] = true.into();
    init["consoleSize"] = serde_json::json!({"height": 24, "width": 80});
    let mut shim = Shim::launch(backend, &init);
    let stdin = shim.mkfifo("c.in");
    let pid = shim.create_with(&stdin, true).unwrap();
    shim.start("").unwrap();
    // Output processing turns each newline into CR LF.
    shim.wait_output(
        "c.out",
        "tty=111 named=1 others=0 foreground=1 size=24x80\r\n",
    );
    let mut input = std::fs::OpenOptions::new()
        .write(true)
        .open(&stdin)
        .unwrap();
    input.write_all(b"hello\r").unwrap();
    shim.wait_output("c.out", "line=[hello]\r\n");
    input.write_all(b"\x03").unwrap();
    shim.wait_output("c.out", "caught 2\r\n");
    shim.resize("", 100, 30);
    shim.wait_output("c.out", "resized 30x100\r\n");
    // An exec process's terminal is its own.
    shim.exec("e1", &["guest", "signals"], "", true).unwrap();
    shim.start("e1").unwrap();
    shim.wait_output(
        "e1.out",
        "tty=111 named=1 others=0 foreground=1 size=0x0\r\n",
    );
    shim.resize("e1", 9, 8);
    shim.wait_output("e1.out", "resized 8x9\r\n");
    shim.kill("e1", 15, false).unwrap();
    assert_eq!(shim.wait("e1"), 7);
    shim.delete("e1").unwrap();
    input.write_all(b"exit 5\r").unwrap();
    assert_eq!(shim.wait(""), 5);
    assert!(!shim.output("c.out").contains("resized 8x9"));
    shim.finish(pid);
}

fn a_terminal_whose_input_ends_before_start_starts(backend: Backend) {
    let mut init = process(&["guest", "exit", "4"]);
    init["terminal"] = true.into();
    let mut shim = Shim::launch(backend, &init);
    let pid = shim.create_with(&shim.mkfifo("c.in"), true).unwrap();
    // Past the shim's `CloseStdin`, which the guest service refuses until the init starts.
    shim.close_stdin("");
    std::thread::sleep(Duration::from_millis(500));
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 4);
    assert!(shim.output("c.out").contains("argv[0]=[guest]"));
    shim.finish(pid);
}

/// The `pid=… ppid=…` line of the `guest pid` output `output`.
fn pids(output: &str) -> (u32, u32) {
    let line = output
        .lines()
        .find(|line| line.starts_with("pid="))
        .unwrap();
    let (own, parent) = line.split_once(' ').unwrap();
    let id = |field: &str, name| field.strip_prefix(name).unwrap().parse().unwrap();
    (id(own, "pid="), id(parent, "ppid="))
}

/// Exec processes join it, as children of the guest service outside it; the end of the container
/// kills them, with their children.
fn the_init_is_the_first_process_of_a_pid_namespace_of_its_own(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "pid"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    shim.wait_output("c.out", "ppid=");
    // Its parent, the guest service, is outside its namespace.
    assert_eq!(pids(&shim.output("c.out")), (1, 0));
    let (status, output) = shim.run("e1", &["guest", "pid", "3"]);
    assert_eq!(status, 3);
    let (exec, parent) = pids(&output);
    assert_ne!(exec, 1, "{output}");
    assert_eq!(parent, 0, "{output}");
    // A child of its own, in its process group, that outlives it.
    shim.exec("e2", &["guest", "family"], "", false).unwrap();
    shim.start("e2").unwrap();
    shim.wait_output("e2.out", "child\n");
    // Through its pidfd, from outside its namespace, where `SIGKILL` reaches an init.
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    assert_eq!(shim.wait("e2"), 137);
    shim.delete("e2").unwrap();
    shim.finish(pid);
}

fn a_container_s_processes_see_only_its_root_file_system(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "root", "wait"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let hidden = "litebox=0 containers=0 up=0\n";
    shim.wait_output("c.out", hidden);
    // An exec process joins the init's root.
    let (status, output) = shim.run("e1", &["guest", "root"]);
    assert_eq!(status, 0);
    assert!(output.ends_with(hidden), "{output}");
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

/// A CRI pod's application container runs in its sandbox's broker, from an image of its own root,
/// which the VM's share serves with the mounts that need the privilege.
fn with_mount_privilege_a_pod_s_application_container_runs_from_its_image(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "root", "wait"]));
    shim.configure(|spec| spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"}));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    // Each hook waits for an exec in the sandbox to finish, including its Delete.
    let release = shim.mkfifo("release");
    let mut gate = File::options()
        .read(true)
        .write(true)
        .open(&release)
        .unwrap();
    let hook = script(
        &shim,
        "block",
        "cat >/dev/null\necho ready >\"$1\"\nread -r line <\"$2\"\necho done >>\"$1\"\n",
    );
    let stages = ["createRuntime", "poststart", "poststop"];
    shim.configure(|spec| {
        for stage in stages {
            spec["hooks"][stage] = serde_json::json!([{
                "path": hook, "args": ["block", shim.path(stage), release], "timeout": 30,
            }]);
        }
    });
    let later = application(&shim, "d", &["guest", "read", "/bin", "/etc/later"]);
    std::fs::write(later.join("rootfs/etc/later"), "later\n").unwrap();
    let create = CreateTaskRequest {
        id: "d".to_owned(),
        bundle: later.to_str().unwrap().to_owned(),
        stdout: format!("file://{}", shim.path("d.out")),
        ..Default::default()
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for stage in stages {
                shim.wait_output(stage, "ready\n");
                assert_eq!(shim.run(stage, &["guest", "exit", "0"]).0, 0);
                writeln!(gate, "go").unwrap();
            }
        });
        assert_eq!(shim.client.create(deadline(), &create).unwrap().pid, pid);
        // Unpacked, the image is gone.
        let images = shim.state_dir().join("images");
        assert_eq!(std::fs::read_dir(images).unwrap().count(), 0);
        let start = StartRequest {
            id: "d".to_owned(),
            ..Default::default()
        };
        shim.client.start(deadline(), &start).unwrap();
        let wait = WaitRequest {
            id: "d".to_owned(),
            ..Default::default()
        };
        assert_eq!(shim.client.wait(deadline(), &wait).unwrap().exit_status, 0);
        assert!(shim.output("d.out").ends_with("link=usr/bin\nlater\n"));
        // The sandbox's root is its own.
        assert_eq!(
            shim.run("e1", &["guest", "read", "/bin", "/etc/later"]).0,
            82
        );
        let delete = DeleteRequest {
            id: "d".to_owned(),
            ..Default::default()
        };
        shim.client.delete(deadline(), &delete).unwrap();
    });
    for stage in stages {
        assert_eq!(shim.output(stage), "ready\ndone\n", "{stage}");
    }
    assert!(!is_gone(pid));
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

/// A CRI pod's application container has its directory binds, as volumes, in its sandbox's broker:
/// the host's directories, live, which a bind nested in another reaches.
fn with_mount_privilege_a_pod_s_application_container_has_its_directory_binds(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "root", "wait"]));
    shim.configure(|spec| spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"}));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let volume = PathBuf::from(shim.path("volume"));
    let nested = PathBuf::from(shim.path("nested"));
    std::fs::create_dir_all(volume.join("nested")).unwrap();
    std::fs::write(volume.join("key"), "created\n").unwrap();
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("n"), "nested\n").unwrap();
    let args = [
        "guest",
        "read",
        "/bin",
        "/etc/volume/key",
        "/etc/volume/nested/n",
    ];
    let with_binds = |id: &str, at: &str, access: &str| {
        let bundle = application(&shim, id, &args);
        let config = bundle.join("config.json");
        let mut spec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
        spec["mounts"].as_array_mut().unwrap().extend([
            serde_json::json!({"destination": "/etc/volume", "type": "bind", "source": volume, "options": ["rbind", "ro"]}),
            serde_json::json!({"destination": at, "type": "bind", "source": nested, "options": ["rbind", access]}),
        ]);
        std::fs::write(&config, spec.to_string()).unwrap();
        bundle
    };
    // The read-only volume has no mount point for the nested one, nor can it get one.
    let bundle = with_binds("e", "/etc/volume/missing", "ro");
    let create = CreateTaskRequest {
        id: "e".to_owned(),
        bundle: bundle.to_str().unwrap().to_owned(),
        ..Default::default()
    };
    let ttrpc::Error::RpcStatus(status) = shim.client.create(deadline(), &create).unwrap_err()
    else {
        unreachable!()
    };
    assert!(
        status.message.contains("needs its mount point"),
        "{status:?}"
    );
    assert!(!shim.state_dir().join("share/volumes/e").exists());
    let bundle = with_binds("d", "/etc/volume/nested", "ro");
    let create = CreateTaskRequest {
        id: "d".to_owned(),
        bundle: bundle.to_str().unwrap().to_owned(),
        stdout: format!("file://{}", shim.path("d.out")),
        ..Default::default()
    };
    assert_eq!(shim.client.create(deadline(), &create).unwrap().pid, pid);
    let staged = shim.state_dir().join("share/volumes/d");
    assert_eq!(std::fs::read_dir(&staged).unwrap().count(), 2);
    // Not a copy.
    std::fs::write(volume.join("key"), "changed\n").unwrap();
    let start = StartRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    shim.client.start(deadline(), &start).unwrap();
    let wait = WaitRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    assert_eq!(shim.client.wait(deadline(), &wait).unwrap().exit_status, 0);
    assert!(
        shim.output("d.out")
            .ends_with("link=usr/bin\nchanged\nnested\n"),
        "{}",
        shim.output("d.out")
    );
    let delete = DeleteRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    shim.client.delete(deadline(), &delete).unwrap();
    assert!(!staged.exists());
    assert_eq!(
        std::fs::read_to_string(volume.join("key")).unwrap(),
        "changed\n"
    );
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

/// A CRI pod's application containers share a writable volume, as `emptyDir`'s, which one of them
/// binds read-only.
fn with_mount_privilege_a_pod_s_application_containers_share_a_writable_volume(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "root", "wait"]));
    shim.configure(|spec| spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"}));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let shared = PathBuf::from(shim.path("shared"));
    std::fs::create_dir(&shared).unwrap();
    // As the kubelet makes an `emptyDir`, which the broker's user writes.
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let run = |id: &str, args: &[&str], read_only: bool| {
        let access = if read_only { "ro" } else { "rw" };
        start_with_bind(&shim, id, args, &shared, "/data", access);
        let wait = WaitRequest {
            id: id.to_owned(),
            ..Default::default()
        };
        let status = shim.client.wait(deadline(), &wait).unwrap().exit_status;
        let delete = DeleteRequest {
            id: id.to_owned(),
            ..Default::default()
        };
        shim.client.delete(deadline(), &delete).unwrap();
        (status, shim.output(&format!("{id}.out")))
    };
    assert_eq!(
        run("d", &["guest", "write", "/data/hello", "from d\n"], false).0,
        0
    );
    assert_eq!(
        std::fs::read_to_string(shared.join("hello")).unwrap(),
        "from d\n"
    );
    let (status, output) = run("f", &["guest", "write", "/data/hello", "from f\n"], true);
    assert_eq!(status, 51);
    assert!(
        output.ends_with("write: Read-only file system\n"),
        "{output}"
    );
    assert_eq!(
        std::fs::read_to_string(shared.join("hello")).unwrap(),
        "from d\n"
    );
    // Refused before the entry is looked up, as Linux refuses it.
    let (status, output) = run("g", &["guest", "unlink", "/data/missing"], true);
    assert_eq!(status, 55);
    assert!(
        output.ends_with("unlink: Read-only file system\n"),
        "{output}"
    );
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

/// A CRI pod's application containers that bind a volume, each at a path of its own, writable or
/// read-only, contend for its files' `flock`s.
fn with_mount_privilege_a_pod_s_application_containers_lock_a_volume_s_files(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "root", "wait"]));
    shim.configure(|spec| spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"}));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let shared = PathBuf::from(shim.path("shared"));
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    let wait = |id: &str| {
        let wait = WaitRequest {
            id: id.to_owned(),
            ..Default::default()
        };
        shim.client.wait(deadline(), &wait).unwrap().exit_status
    };
    let hold = ["guest", "lock", "/data/lock", "hold"];
    start_with_bind(&shim, "d", &hold, &shared, "/data", "rw");
    shim.wait_output("d.out", "locked\n");
    let try_lock = ["guest", "lock", "/other/lock", "try"];
    start_with_bind(&shim, "e", &try_lock, &shared, "/other", "ro");
    assert_eq!(wait("e"), 0);
    assert!(
        shim.output("e.out").ends_with("busy\n"),
        "{}",
        shim.output("e.out")
    );
    let kill = KillRequest {
        id: "d".to_owned(),
        signal: 9,
        ..Default::default()
    };
    shim.client.kill(deadline(), &kill).unwrap();
    assert_eq!(wait("d"), 137);
    for id in ["d", "e"] {
        let delete = DeleteRequest {
            id: id.to_owned(),
            ..Default::default()
        };
        shim.client.delete(deadline(), &delete).unwrap();
    }
    // Unmounted with the last container that binds it.
    let staged = shim.state_dir().join("share/staged");
    assert_eq!(std::fs::read_dir(staged).unwrap().count(), 0);
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

/// A CRI pod's application containers connect through a Unix socket in a volume, as sidecars do,
/// each binding it at a path of its own, the client read-only, with a deprivileged broker. The
/// volumes, fresh tmpfs, give their sockets the same inode number. A socket's file outlives it.
fn with_mount_privilege_a_pod_s_application_containers_connect_through_a_volume(backend: Backend) {
    let env = [("LITEBOX_USER", "4242:4243")];
    let mut shim = Shim::launch_as(backend, &process(&["guest", "root", "wait"]), &env, 0o022);
    // The user traverses it to the broker and the state root.
    std::fs::set_permissions(shim.dir.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
    shim.configure(|spec| spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"}));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let pairs = [("d", "e"), ("f", "g")];
    let volume = |server: &str| PathBuf::from(shim.path(&format!("volume-{server}")));
    let wait = |id: &str| {
        let wait = WaitRequest {
            id: id.to_owned(),
            ..Default::default()
        };
        let status = shim.client.wait(deadline(), &wait).unwrap().exit_status;
        (status, shim.output(&format!("{id}.out")))
    };
    for (server, _) in pairs {
        let shared = volume(server);
        std::fs::create_dir(&shared).unwrap();
        let flags = rustix::mount::MountFlags::empty();
        rustix::mount::mount("tmpfs", &shared, "tmpfs", flags, c"mode=0777").unwrap();
        let listen = ["guest", "listen", "/sockets/app.sock"];
        start_with_bind(&shim, server, &listen, &shared, "/sockets", "rw");
        shim.wait_output(&format!("{server}.out"), "listening\n");
    }
    let ino = |server: &str| {
        std::fs::metadata(volume(server).join("app.sock"))
            .unwrap()
            .ino()
    };
    assert_eq!(ino("d"), ino("f"), "the volumes' sockets must collide");
    for (server, client) in pairs {
        let args = ["guest", "connect", "/run/app/app.sock", client];
        start_with_bind(&shim, client, &args, &volume(server), "/run/app", "ro");
        let (client_status, client_output) = wait(client);
        // Else the server would wait in its accept until the test times out.
        assert_eq!(client_status, 0, "client: {client_output}");
        let (server_status, server_output) = wait(server);
        let outputs = format!(
            "client {client_status}: {client_output}\nserver {server_status}: {server_output}"
        );
        assert_eq!(server_status, 0, "{outputs}");
        assert!(
            server_output.ends_with(&format!("got={client}\n")),
            "{outputs}"
        );
    }
    let args = ["guest", "connect", "/run/app/app.sock", "h"];
    start_with_bind(&shim, "h", &args, &volume("d"), "/run/app", "ro");
    let (status, output) = wait("h");
    assert_eq!(status, 54, "{output}");
    assert!(
        output.ends_with("connect: Connection refused\n"),
        "{output}"
    );
    for id in ["d", "e", "f", "g", "h"] {
        let delete = DeleteRequest {
            id: id.to_owned(),
            ..Default::default()
        };
        shim.client.delete(deadline(), &delete).unwrap();
    }
    for (server, _) in pairs {
        rustix::mount::unmount(volume(server), rustix::mount::UnmountFlags::DETACH).unwrap();
    }
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

const SANDBOX_ID: &str = "io.kubernetes.cri.sandbox-id";

/// The bundle of the application container `id` of the pod whose sandbox is `shim`'s container:
/// a copy of the sandbox's root, running `args`.
fn application(shim: &Shim, id: &str, args: &[&str]) -> PathBuf {
    let bundle = shim.dir.path().join(id);
    std::fs::create_dir(&bundle).unwrap();
    let copied = Command::new("cp")
        .arg("-a")
        .arg(shim.bundle.join("rootfs"))
        .arg(bundle.join("rootfs"))
        .status()
        .unwrap();
    assert!(copied.success());
    let mut spec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(shim.bundle.join("config.json")).unwrap()).unwrap();
    spec["process"] = process(args);
    std::fs::write(bundle.join("config.json"), spec.to_string()).unwrap();
    bundle
}

/// Creates and starts the application container `id` (see [`application`]), its output in
/// `<id>.out`, with `source` bound at `at`, `access` (`rw` or `ro`).
fn start_with_bind(shim: &Shim, id: &str, args: &[&str], source: &Path, at: &str, access: &str) {
    let bundle = application(shim, id, args);
    let config = bundle.join("config.json");
    let mut spec: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    spec["mounts"].as_array_mut().unwrap().push(
        serde_json::json!({"destination": at, "type": "bind", "source": source, "options": ["rbind", access]}),
    );
    std::fs::write(&config, spec.to_string()).unwrap();
    start_application(shim, id, &bundle);
}

fn start_application(shim: &Shim, id: &str, bundle: &Path) {
    let create = CreateTaskRequest {
        id: id.to_owned(),
        bundle: bundle.to_str().unwrap().to_owned(),
        stdout: format!("file://{}", shim.path(&format!("{id}.out"))),
        ..Default::default()
    };
    shim.client.create(deadline(), &create).unwrap();
    let start = StartRequest {
        id: id.to_owned(),
        ..Default::default()
    };
    shim.client.start(deadline(), &start).unwrap();
}

/// A CRI pod goes on once containerd deletes its sandbox, whose pause exited, and its daemon ends
/// with its last container, though its working directory, the sandbox's bundle, is gone.
fn with_mount_privilege_a_pod_outlives_its_sandbox(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "root", "wait"]));
    shim.configure(|spec| {
        spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"});
        spec["hostname"] = "pod-server".into();
    });
    let cgroup = test_cgroup(backend);
    if let Some((path, _)) = &cgroup {
        shim.configure(|spec| {
            spec["linux"]["cgroupsPath"] = serde_json::json!(path.join("sandbox"));
            spec["linux"]["resources"] = serde_json::json!({
                "memory": {"limit":64<<20,"swap":64<<20}, "cpu":{"shares":2,"quota":100_000}
            });
            spec["annotations"]["io.kubernetes.cri.sandbox-memory"] = "536870912".into();
            spec["annotations"]["io.kubernetes.cri.sandbox-cpu-quota"] = "200000".into();
            spec["annotations"]["io.kubernetes.cri.sandbox-cpu-shares"] = "1024".into();
        });
    }
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    // `application` copies this spec. Only the sandbox sets the pod's hostname.
    shim.configure(|spec| spec["hostname"] = "ignored".into());
    let bundle = application(&shim, "d", &["guest", "root", "wait"]);
    let create = CreateTaskRequest {
        id: "d".to_owned(),
        bundle: bundle.to_str().unwrap().to_owned(),
        stdout: format!("file://{}", shim.path("d.out")),
        ..Default::default()
    };
    shim.client.create(deadline(), &create).unwrap();
    let start = StartRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    shim.client.start(deadline(), &start).unwrap();
    for output in ["c.out", "d.out"] {
        shim.wait_output(output, "up=0\n");
        assert!(
            shim.output(output).contains("hostname=pod-server\n"),
            "{}",
            shim.output(output)
        );
    }
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.delete("").unwrap();
    let state = StateRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    let running = shim.client.state(deadline(), &state).unwrap();
    assert_eq!(running.status.enum_value().unwrap(), Status::RUNNING);
    if let Some((path, dir)) = &cgroup {
        let membership = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        assert_eq!(membership.trim(), format!("0::{}/sandbox", path.display()));
        let read = |file: &str| std::fs::read_to_string(dir.join("sandbox").join(file)).unwrap();
        assert_eq!(read("cpu.weight"), "100\n");
        assert_eq!(read("cpu.max"), "200000 100000\n");
        let max: u64 = read("memory.max").trim().parse().unwrap();
        match backend {
            Backend::Userland => assert_eq!(max, 512 << 20),
            Backend::Vm | Backend::CloudHypervisor => assert!(max > (640 << 20)),
        }
    }
    let kill = KillRequest {
        id: "d".to_owned(),
        signal: 9,
        ..Default::default()
    };
    shim.client.kill(deadline(), &kill).unwrap();
    let wait = WaitRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    assert_eq!(
        shim.client.wait(deadline(), &wait).unwrap().exit_status,
        137
    );
    let delete = DeleteRequest {
        id: "d".to_owned(),
        ..Default::default()
    };
    shim.client.delete(deadline(), &delete).unwrap();
    assert!(is_gone(pid));
    assert!(!shim.state_dir().exists());
    if let Some((_, dir)) = cgroup {
        assert!(!dir.join("sandbox").exists());
        std::fs::remove_dir(dir).unwrap();
    }
    std::fs::remove_dir_all(shim.dir.path().join("shim")).unwrap();
    shim.shutdown();
    wait_until("the daemon did not exit", || {
        shim.daemon.try_wait().unwrap().is_some()
    });
    assert!(shim.daemon.wait().unwrap().success());
    assert!(!shim.dir.path().join("shim.sock").exists());
}

/// As the convention of reloading a container with `kill -HUP 1` expects.
fn an_exec_process_signals_the_init_as_process_1(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "signals"]));
    // Its input never ends.
    let pid = shim.create_with(&shim.mkfifo("c.in"), false).unwrap();
    shim.start("").unwrap();
    // Its handlers are set.
    shim.wait_output("c.out", "size=");
    assert_eq!(shim.run("e1", &["guest", "kill", "1", "1"]).0, 0);
    shim.wait_output("c.out", "caught 1\n");
    shim.kill("", 15, false).unwrap();
    assert_eq!(shim.wait(""), 7);
    shim.finish(pid);
}

fn kills_reach_their_process(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "signals"]));
    // Its input never ends.
    let pid = shim.create_with(&shim.mkfifo("c.in"), false).unwrap();
    shim.start("").unwrap();
    // A missing program, searched for or not, is the request's mistake; the guest service's
    // message, which names it, is truncated.
    let long = format!("/no/such/{}", "program/".repeat(1024));
    for program in ["missing", "/no/such/program", &long] {
        shim.exec("e0", &[program], "", false).unwrap();
        let ttrpc::Error::RpcStatus(status) = shim.start("e0").unwrap_err() else {
            unreachable!()
        };
        assert_eq!(status.code(), Code::INVALID_ARGUMENT, "{status:?}");
        let length = status.message.len();
        assert!(length < 4200, "{length} bytes");
        shim.delete("e0").unwrap();
    }
    shim.exec("e1", &["guest", "family"], "", false).unwrap();
    shim.start("e1").unwrap();
    shim.wait_output("e1.out", "child\n");
    // Not supported yet, as LiteBox would end the process: `SIGSTOP` fails, and it runs on.
    let stop = shim.kill("e1", 19, false).unwrap_err();
    assert_eq!(code(&stop), Code::UNIMPLEMENTED);
    assert_eq!(shim.state("e1"), (Status::RUNNING, 0));
    shim.kill("e1", 9, false).unwrap();
    assert_eq!(shim.wait("e1"), 137);
    assert_eq!(
        code(&shim.kill("e1", 9, false).unwrap_err()),
        Code::NOT_FOUND
    );
    shim.delete("e1").unwrap();
    shim.kill("", 15, false).unwrap();
    assert_eq!(shim.wait(""), 7);
    assert!(shim.output("c.out").ends_with("caught 15\n"));
    shim.finish(pid);
}

/// `Create` with the root file system mounts `(type, source, options)`.
fn create_mounted(shim: &Shim, mounts: &[(&str, &Path, &str)]) -> ttrpc::Result<u32> {
    let mounts = mounts.iter().map(|(type_, source, options)| Mount {
        type_: (*type_).to_owned(),
        source: source.to_str().unwrap().to_owned(),
        options: options.split(',').map(str::to_owned).collect(),
        ..Default::default()
    });
    shim.create_by(|request| request.rootfs = mounts.collect())
}

/// Whether anything is mounted at or below `path`, by the canonical, octal-escaped (`\040`) mount
/// points of `/proc/self/mountinfo`.
fn mounted_below(path: &Path) -> bool {
    let path = path.canonicalize().unwrap();
    let mounts = std::fs::read("/proc/self/mountinfo").unwrap();
    mounts.split(|&byte| byte == b'\n').any(|line| {
        let Some(mut point) = line.split(|&byte| byte == b' ').nth(4) else {
            return false;
        };
        let mut decoded = Vec::new();
        while let Some((&byte, rest)) = point.split_first() {
            let octal = rest
                .get(..3)
                .and_then(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok());
            let (byte, skipped) = match octal {
                Some(code) if byte == b'\\' => (code, 3),
                _ => (byte, 0),
            };
            decoded.push(byte);
            point = &rest[skipped..];
        }
        Path::new(OsStr::from_bytes(&decoded)).starts_with(&path)
    })
}

/// Whether this process may mount: a bind mount of a scratch directory onto itself, undone.
fn can_mount() -> bool {
    let dir = tempfile::tempdir().unwrap();
    let bound = rustix::mount::mount_bind(dir.path(), dir.path()).is_ok();
    if bound {
        rustix::mount::unmount(dir.path(), rustix::mount::UnmountFlags::DETACH).unwrap();
    }
    bound
}

fn without_mount_privilege_root_file_system_mounts_fail_create(backend: Backend) {
    if can_mount() {
        eprintln!("skipped: runs without mount privilege only");
        return;
    }
    let shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let started = Instant::now();
    let rootfs = shim.bundle.join("rootfs");
    let failed = create_mounted(&shim, &[("bind", &rootfs, "rbind")]);
    let ttrpc::Error::RpcStatus(status) = failed.unwrap_err() else {
        unreachable!()
    };
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(status.code(), Code::INTERNAL);
    assert!(status.message.contains("EPERM"), "{status:?}");
    assert!(!shim.state_dir().exists());
}

fn with_mount_privilege_bind_and_overlay_mounts_are_read_then_unmounted(backend: Backend) {
    let args = ["guest", "read", "/bin/sh", "/etc/upper", "/etc/hidden"];
    for round in ["failed", "bind", "overlay"] {
        let overlay = round == "overlay";
        let mut shim = Shim::launch(backend, &process(&args));
        // containerd's snapshot, outside the bundle, whose `rootfs` the shim creates.
        let dir = shim.dir.path().to_owned();
        let (lower, upper, work) = (dir.join("lower"), dir.join("upper"), dir.join("work"));
        std::fs::rename(shim.bundle.join("rootfs"), &lower).unwrap();
        if round == "failed" {
            // The second mount fails once the first one is made.
            let mounts = [
                ("bind", &*lower, "rbind"),
                ("bind", &dir.join("none"), "rbind"),
            ];
            let ttrpc::Error::RpcStatus(status) = create_mounted(&shim, &mounts).unwrap_err()
            else {
                unreachable!()
            };
            assert!(status.message.contains("none: "), "{status:?}");
            assert!(!mounted_below(&dir) && !shim.state_dir().exists());
            continue;
        }
        let created = if overlay {
            std::fs::create_dir_all(upper.join("etc")).unwrap();
            std::fs::create_dir(&work).unwrap();
            std::fs::write(upper.join("etc/upper"), "upper\n").unwrap();
            // A whiteout: the upper layer hides the lower one's file.
            let whiteout = rustix::fs::mknodat(
                rustix::fs::CWD,
                upper.join("etc/hidden"),
                rustix::fs::FileType::CharacterDevice,
                rustix::fs::Mode::empty(),
                0,
            );
            match whiteout {
                Ok(()) => std::fs::write(lower.join("etc/hidden"), "hidden\n").unwrap(),
                Err(_) => eprintln!("no whiteout: mknod of 0:0 is refused here"),
            }
            let (work, upper, lower) = (work.display(), upper.display(), lower.display());
            let options = format!("index=off,workdir={work},upperdir={upper},lowerdir={lower}");
            create_mounted(&shim, &[("overlay", Path::new("overlay"), &options)])
        } else {
            std::fs::write(lower.join("etc/upper"), "upper\n").unwrap();
            // Named through a symlink, which unmounting must resolve.
            std::os::unix::fs::symlink(&shim.bundle, dir.join("link")).unwrap();
            shim.bundle = dir.join("link");
            create_mounted(&shim, &[("bind", &lower, "rbind,rw")])
        };
        let pid = created.unwrap();
        assert!(!mounted_below(&shim.bundle), "{round}");
        shim.start("").unwrap();
        // The lower layer's guest and link, the upper layer's file, no hidden file (82).
        assert_eq!(shim.wait(""), 82);
        let output = shim.output("c.out");
        assert!(output.ends_with("link=/bin/guest\nupper\n"), "{output}");
        if overlay {
            shim.finish(pid);
        } else {
            let members = group_members(pid);
            shim.daemon.kill().unwrap();
            shim.daemon.wait().unwrap();
            wait_until("the broker's group outlived the daemon", || members() == 0);
            // A dead daemon's orphaned mounter holds the bundle's lock, and mounts while the
            // `delete` action's cleaner waits for it.
            let lock = File::open(&shim.bundle).unwrap();
            rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
            let bundle = shim.bundle.canonicalize().unwrap();
            let deleted = shim.delete_action_while(|delete| {
                let waits = || {
                    processes_with(1, delete).into_iter().any(|cleaner| {
                        let fds = std::fs::read_dir(format!("/proc/{cleaner}/fd")).into_iter();
                        let mut fds = fds.flatten().flatten();
                        fds.any(|fd| std::fs::read_link(fd.path()).is_ok_and(|open| open == bundle))
                    })
                };
                wait_until(
                    "the delete action's cleaner did not lock the bundle",
                    || waits() || is_gone(delete),
                );
                rustix::mount::mount_bind(&lower, bundle.join("rootfs")).unwrap();
                drop(lock);
            });
            assert_eq!(deleted, 137);
        }
        assert!(!mounted_below(&dir));
    }
}

#[test]
#[ignore = "needs root and users other than root; CI runs it under `unshare --map-auto -rm`"]
fn with_litebox_user_the_guardian_broker_and_runners_run_as_that_user() {
    // With `LITEBOX_ROOT_BROKER=1`, the guardian and the broker stay root, and only they can read
    // below a 0700 directory of root's.
    for root_broker in ["0", "1"] {
        let env = [
            ("LITEBOX_USER", "4242:4243"),
            ("LITEBOX_ROOT_BROKER", root_broker),
        ];
        // The strictest umask: what the user reads must not depend on it.
        let mut shim = Shim::launch_as(
            Backend::Userland,
            &process(&["guest", "family"]),
            &env,
            0o077,
        );
        // The user traverses it to the broker and the state root.
        std::fs::set_permissions(shim.dir.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
        let private = shim.path("private");
        std::fs::create_dir(&private).unwrap();
        let mode = if root_broker == "1" { 0o700 } else { 0o755 };
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(mode)).unwrap();
        let data = shim.path("private/data");
        std::fs::create_dir(&data).unwrap();
        std::fs::write(shim.path("private/data/in"), "in\n").unwrap();
        shim.configure(|spec| {
            spec["mounts"] = serde_json::json!([{"destination": "/data", "type": "bind", "source": data, "options": ["ro"]}]);
        });
        let broker = shim.create().unwrap();
        shim.start("").unwrap();
        shim.wait_output("c.out", "child\n");
        // The daemon's umask is 0: the bridge must still be the broker's user's only.
        let sockets = std::fs::read_dir(shim.path("state/.vsock")).unwrap();
        let bridge = sockets.map(|dir| dir.unwrap().path().join("vsock")).next();
        assert_eq!(bridge.unwrap().metadata().unwrap().mode() & 0o077, 0);
        let guardian = stat_fields(broker).unwrap()[1].parse().unwrap();
        // The guest service's, the init's and its child's.
        let runners = processes_with(1, broker);
        assert!(runners.len() >= 3, "{runners:?}");
        for pid in [guardian, broker].into_iter().chain(runners) {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            let ids: Vec<_> = status
                .lines()
                .filter(|line| {
                    ["Uid:", "Gid:", "Groups:"]
                        .iter()
                        .any(|name| line.starts_with(name))
                })
                .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
                .collect();
            if root_broker == "1" && [guardian, broker].contains(&pid) {
                assert_eq!(ids[..2], ["Uid: 0 0 0 0", "Gid: 0 0 0 0"], "{pid}");
                continue;
            }
            let expected = [
                "Uid: 4242 4242 4242 4242",
                "Gid: 4243 4243 4243 4243",
                "Groups:",
            ];
            assert_eq!(ids, expected, "{pid}");
        }
        let (status, output) = shim.run("e1", &["guest", "read", "/bin/sh", "/data/in"]);
        assert_eq!(status, 0, "{output}");
        assert!(output.ends_with("link=/bin/guest\nin\n"), "{output}");
        shim.kill_and_finish(broker);
    }
}

/// The VMM, here the daemon's user's, opens the payload in the state directory by path: an earlier
/// container's broker user, who may own the directory, loses it.
fn as_root_a_vm_takes_back_a_state_directory_another_user_owns(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let state = shim.state_dir();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .unwrap();
    std::os::unix::fs::chown(&state, Some(4242), Some(4243)).unwrap();
    let vmm = shim.create().unwrap();
    let daemon = std::fs::metadata(shim.dir.path()).unwrap().uid();
    let metadata = std::fs::metadata(&state).unwrap();
    assert_eq!((metadata.uid(), metadata.mode() & 0o7777), (daemon, 0o700));
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0);
    shim.finish(vmm);
}

/// The VM's guardian, device daemon, if any, and VMM have `/dev/kvm`'s group as their only
/// supplementary group, unless it is root's or the overflow group (one the user namespace does not
/// map).
fn with_litebox_user_the_vm_runs_as_that_user(backend: Backend) {
    let env = [("LITEBOX_USER", "4242:4243"), ("LITEBOX_ROOT_BROKER", "1")];
    // The strictest umask: what the user reads must not depend on it.
    let mut shim = Shim::launch_as(backend, &process(&["guest", "family"]), &env, 0o077);
    // The user traverses it to the VM's programs and the state root.
    std::fs::set_permissions(shim.dir.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
    let vmm = shim.create().unwrap();
    // The state directory, with the payload, is the daemon's: the user only traverses it.
    let daemon = std::fs::metadata(shim.dir.path()).unwrap().uid();
    let state = std::fs::metadata(shim.state_dir()).unwrap();
    assert_eq!(
        (state.uid(), state.gid(), state.mode() & 0o7777),
        (daemon, 4243, 0o710)
    );
    shim.start("").unwrap();
    shim.wait_output("c.out", "child\n");
    let guardian = stat_fields(vmm).unwrap()[1].parse().unwrap();
    // The device daemon and QEMU, or Cloud Hypervisor.
    let children = processes_with(1, guardian);
    let expected = if backend == Backend::Vm { 2 } else { 1 };
    assert_eq!(children.len(), expected, "{children:?}");
    // `/dev/kvm`'s group, unless there is none (TCG), or it is root's or the overflow group.
    let overflow: u32 = std::fs::read_to_string("/proc/sys/kernel/overflowgid")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let expected: Vec<String> = std::fs::metadata("/dev/kvm")
        .ok()
        .map(|kvm| kvm.gid())
        .filter(|kvm| ![0, overflow].contains(kvm))
        .map(|kvm| kvm.to_string())
        .into_iter()
        .collect();
    for pid in [guardian].into_iter().chain(children) {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let line = |name| status.lines().find(|line| line.starts_with(name)).unwrap();
        let ids = |name| line(name).split_whitespace().skip(1).collect::<Vec<_>>();
        assert_eq!(ids("Uid:"), ["4242"; 4], "{pid}");
        assert_eq!(ids("Gid:"), ["4243"; 4], "{pid}");
        assert_eq!(ids("Groups:"), expected, "{pid}");
    }
    shim.kill_and_finish(vmm);
}

#[test]
fn an_unreachable_systemd_manager_never_leaves_a_pod_running_unlimited() {
    let dir = tempfile::tempdir().unwrap();
    // With a full queue, on which a blocking connection would hang.
    let bus = dir.path().join("bus");
    let listener = std::os::unix::net::UnixListener::bind(&bus).unwrap();
    rustix::net::listen(&listener, 0).unwrap();
    let _queued = std::os::unix::net::UnixStream::connect(&bus).unwrap();
    let bus = format!("unix:path={}", bus.display());
    let shim = Shim::launch_as(
        Backend::Userland,
        &process(&["guest", "exit", "0"]),
        &[
            ("DBUS_SYSTEM_BUS_ADDRESS", &bus),
            ("DBUS_SESSION_BUS_ADDRESS", &bus),
        ],
        0,
    );
    shim.configure(|spec| {
        spec["linux"]["cgroupsPath"] = "system.slice:cri-containerd:missing".into();
    });
    let err = format!("{:?}", shim.create().unwrap_err());
    assert!(err.contains("cri-containerd-missing.scope"), "{err}");
    assert!(!shim.state_dir().exists());
}

fn the_systemd_scope_contains_the_broker_but_not_the_daemon(backend: Backend) {
    let Ok(bus) = std::env::var("LITEBOX_TEST_SYSTEMD_BUS") else {
        eprintln!("skipped: LITEBOX_TEST_SYSTEMD_BUS is unset");
        return;
    };
    let manager = if bus == "system" {
        "--system"
    } else {
        "--user"
    };
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    // Root's broker runs as another user.
    std::fs::set_permissions(shim.dir.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
    let id = shim.daemon.id();
    let slice = "app.slice";
    // systemd escapes a leading underscore in the directory's name.
    let unit = format!("_litebox-{id}.scope");
    let scope = format!("_{unit}");
    shim.configure(|spec| {
        spec["linux"]["cgroupsPath"] = format!("{slice}:_litebox:{id}").into();
        spec["annotations"] = serde_json::json!({
            "io.kubernetes.cri.sandbox-cpu-quota":"25000",
            "io.kubernetes.cri.sandbox-cpu-period":"100000",
        });
        spec["linux"]["resources"]["unified"] =
            serde_json::json!({"cpu.weight.nice": "10", "memory.low": "64M"});
    });
    // A predecessor of the same name that is still ending.
    let mut old = Command::new("systemd-run")
        .args([manager, "--scope", "--slice", slice, "--unit", &unit])
        .args(["sh", "-c", "echo && exec sleep 1"])
        .env("DBUS_SESSION_BUS_ADDRESS", &bus)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut started = [0];
    old.stdout.take().unwrap().read_exact(&mut started).unwrap();
    let pid = shim.create().unwrap();
    assert!(old.wait().unwrap().success());
    let member = |pid| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let membership = member(pid);
    assert!(
        membership
            .trim()
            .ends_with(&format!("/{slice}/{scope}/pod")),
        "{membership}"
    );
    let guardian: u32 = stat_fields(pid).unwrap()[1].parse().unwrap();
    assert_eq!(member(guardian), membership);
    assert!(!member(id).contains(&scope));
    let dir = Path::new("/sys/fs/cgroup").join(membership.trim().strip_prefix("0::/").unwrap());
    assert_eq!(
        std::fs::read_to_string(dir.join("cpu.max")).unwrap(),
        "25000 100000\n"
    );
    // The scope, not its only child, competes with other pods.
    for (file, value) in [("cpu.weight", "11\n"), ("memory.low", "67108864\n")] {
        let scope = dir.parent().unwrap().join(file);
        assert_eq!(std::fs::read_to_string(scope).unwrap(), value, "{file}");
    }
    // Outside the guardian's process tree.
    let mut extra = Command::new("sleep").arg("1000").spawn().unwrap();
    std::fs::write(dir.join("cgroup.procs"), extra.id().to_string()).unwrap();
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0);
    shim.finish(pid);
    wait_until("Delete left a process", || {
        extra.try_wait().unwrap().is_some()
    });
    wait_until("systemd did not collect the scope", || {
        !dir.parent().unwrap().exists()
    });
}

fn test_cgroup(backend: Backend) -> Option<(PathBuf, PathBuf)> {
    let Some(parent) = std::env::var_os("LITEBOX_TEST_CGROUP") else {
        eprintln!("skipped: LITEBOX_TEST_CGROUP is unset");
        return None;
    };
    let tid = rustix::thread::gettid().as_raw_pid();
    let path = Path::new(&parent).join(format!("{backend:?}-{tid}"));
    let dir = Path::new("/sys/fs/cgroup").join(path.strip_prefix("/").unwrap());
    Some((path, dir))
}

#[test]
#[ignore = "needs a delegated cgroup"]
fn as_root_the_daemon_can_run_in_the_parent_cgroup() {
    let Some((path, dir)) = test_cgroup(Backend::Userland) else {
        return;
    };
    for (resources, controllers, kind) in [
        (serde_json::json!({}), "", "domain"),
        (
            serde_json::json!({"pids":{"limit":512}}),
            "pids",
            "threaded",
        ),
    ] {
        let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "exit", "0"]));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("cgroup.procs"), shim.daemon.id().to_string()).unwrap();
        shim.configure(|spec| {
            spec["linux"]["cgroupsPath"] = serde_json::json!(path.join("leaf"));
            spec["linux"]["resources"] = resources;
        });
        shim.create().unwrap();
        let read = |file: &str| std::fs::read_to_string(dir.join(file)).unwrap();
        assert_eq!(read("cgroup.subtree_control").trim(), controllers);
        assert_eq!(read("leaf/cgroup.type").trim(), kind);
        // Outside the guardian's process tree. Threaded leaves lack cgroup.kill.
        let mut extra = Command::new("sleep").arg("1000").spawn().unwrap();
        std::fs::write(dir.join("leaf/cgroup.procs"), extra.id().to_string()).unwrap();
        shim.daemon.kill().unwrap();
        shim.daemon.wait().unwrap();
        assert_eq!(shim.delete_action(), 137);
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&extra.wait().unwrap()),
            Some(9)
        );
        std::fs::remove_dir(&dir).unwrap();
    }
}

#[test]
#[ignore = "needs a delegated cgroup"]
fn as_root_only_the_cgroup_leaf_is_exclusive() {
    let Some((path, dir)) = test_cgroup(Backend::Userland) else {
        return;
    };
    let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "exit", "0"]));
    // Another Create has made the parent but has not yet enabled its controllers.
    std::fs::create_dir(&dir).unwrap();
    shim.configure(|spec| {
        spec["linux"]["cgroupsPath"] = serde_json::json!(path.join("leaf"));
        spec["annotations"] = serde_json::json!({"io.kubernetes.cri.sandbox-memory":"0"});
        spec["linux"]["resources"] = serde_json::json!({
            "memory":{"limit":64<<20,"swap":64<<20}, "pids":{},
            "cpu":{"period":200_000}, "unified":{"cpu.max":"50000"}
        });
    });
    let pid = shim.create().unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("leaf/cpu.max")).unwrap(),
        "50000 200000\n"
    );
    let child = dir.join("leaf/busy");
    std::fs::create_dir(&child).unwrap();
    assert!(shim.delete("").is_err());
    std::fs::remove_dir(child).unwrap();
    shim.finish(pid);
    std::fs::remove_dir(dir).unwrap();
}

#[test]
#[ignore = "needs a delegated cgroup"]
fn as_root_cgroup_conflicts_are_checked_after_unified_overrides() {
    let Some((path, dir)) = test_cgroup(Backend::Userland) else {
        return;
    };
    let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "exit", "0"]));
    shim.configure(|spec| {
        spec["linux"]["cgroupsPath"] = serde_json::json!(path);
        spec["linux"]["resources"] = serde_json::json!({
            "cpu":{"shares":1024}, "memory":{"limit":256<<20,"swap":256<<20},
            "unified":{"cpu.idle":"1","cpu.weight":"100","memory.max":"128M"}
        });
    });
    assert_eq!(code(&shim.create().unwrap_err()), Code::INVALID_ARGUMENT);
    shim.configure(|spec| {
        spec["linux"]["resources"]["unified"]
            .as_object_mut()
            .unwrap()
            .remove("cpu.weight");
    });
    let pid = shim.create().unwrap();
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    assert_eq!(read("cpu.idle"), "1\n");
    assert_eq!(read("memory.max"), "134217728\n");
    if dir.join("memory.swap.max").exists() {
        assert_eq!(read("memory.swap.max"), "0\n");
    }
    shim.finish(pid);
}

#[test]
#[ignore = "needs a delegated cgroup"]
fn as_root_failed_create_defers_poststop_until_the_cgroup_is_removed() {
    let Some((path, dir)) = test_cgroup(Backend::Userland) else {
        return;
    };
    let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "exit", "0"]));
    let child = dir.join("busy");
    let fail = script(&shim, "fail", "mkdir \"$1\"; exit 1");
    let hook = script(
        &shim,
        "hook",
        "if test -d \"$1\"; then echo early; else echo poststop; fi >> \"$2\"",
    );
    shim.configure(|spec| {
        spec["linux"]["cgroupsPath"] = serde_json::json!(path);
        spec["hooks"] = serde_json::json!({
            "createRuntime": [{"path": fail, "args": ["fail", child]}],
            "poststop": [{"path": hook, "args": ["hook", dir, shim.path("order")]}],
        });
    });
    assert!(shim.create().is_err());
    assert!(!Path::new(&shim.path("order")).exists());
    shim.daemon.kill().unwrap();
    shim.daemon.wait().unwrap();
    std::fs::remove_dir(child).unwrap();
    assert_eq!(shim.delete_action(), 137);
    assert_eq!(shim.output("order"), "poststop\n");
}

#[test]
#[ignore = "needs a delegated cgroup and mount privilege"]
fn as_root_a_deleted_sandbox_s_cgroup_cleanup_can_be_retried() {
    let Some((path, dir)) = test_cgroup(Backend::Userland) else {
        return;
    };
    let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "root", "wait"]));
    shim.configure(|spec| {
        spec["annotations"] = serde_json::json!({SANDBOX_ID: "c"});
        spec["linux"]["cgroupsPath"] = serde_json::json!(path);
    });
    shim.create().unwrap();
    shim.start("").unwrap();
    let bundle = application(&shim, "d", &["guest", "exit", "0"]);
    let create = CreateTaskRequest {
        id: "d".to_owned(),
        bundle: bundle.to_str().unwrap().to_owned(),
        ..Default::default()
    };
    shim.client.create(deadline(), &create).unwrap();
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.delete("").unwrap();
    let child = dir.join("busy");
    std::fs::create_dir(&child).unwrap();
    shim.daemon.kill().unwrap();
    shim.daemon.wait().unwrap();
    shim.bundle = bundle;
    let delete = || shim.delete_action_command_of("d").output().unwrap();
    assert!(!delete().status.success());
    std::fs::remove_dir(child).unwrap();
    assert!(delete().status.success());
    assert!(!dir.exists());
    assert!(!shim.state_dir().exists());
}

fn as_root_the_broker_joins_or_creates_the_container_s_network_namespace(backend: Backend) {
    let namespace = |pid: &dyn std::fmt::Display| {
        let path = format!("/proc/{pid}/ns/net");
        std::fs::metadata(path).unwrap().ino()
    };
    // Joined: one held by a child, killed alone before anything can panic, whose loopback the
    // userland guest reaches at 127.0.0.1 and the VMs' guests at 10.0.2.1.
    let mut holder = Command::new("unshare")
        .args(["--net", "sh", "-c", "ip link set lo up && exec sleep 60"])
        .spawn()
        .unwrap();
    let path = format!("/proc/{}/ns/net", holder.id());
    wait_until("the child did not unshare", || {
        std::fs::read_to_string(format!("/proc/{}/comm", holder.id())).unwrap() == "sleep\n"
    });
    let held = std::fs::File::open(&path).unwrap();
    // A socket stays in the namespace it was created in.
    let server = std::thread::spawn(move || {
        move_into_link_name_space(held.as_fd(), Some(LinkNameSpaceType::Network)).unwrap();
        std::net::TcpListener::bind("127.0.0.1:0").unwrap()
    })
    .join()
    .unwrap();
    let port = server.local_addr().unwrap().port();
    let server = serve_once(server);
    let loopback = match backend {
        Backend::Userland => "127.0.0.1",
        Backend::Vm | Backend::CloudHypervisor => "10.0.2.1",
    };
    let mut shim = Shim::launch(
        backend,
        &process(&["guest", "tcp", &format!("{loopback}:{port}")]),
    );
    shim.configure(|spec| {
        spec["linux"] = serde_json::json!({"namespaces": [{"type": "network", "path": path}]});
        spec["annotations"] =
            serde_json::json!({"io.litebox.egress.tcp": format!("{loopback}/32:{port}")});
    });
    let broker = shim.create();
    let joined = broker.as_ref().map(|broker| namespace(broker));
    let held = namespace(&holder.id());
    holder.kill().unwrap();
    holder.wait().unwrap();
    assert_eq!(joined.unwrap(), held);
    // The broker and the server keep the namespace.
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0, "{}", shim.output("c.out"));
    assert!(shim.output("c.out").ends_with("tcp=[ping-pong]\n"));
    server.join().unwrap();
    shim.finish(broker.unwrap());
    // New: its loopback up, and the guest runs.
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    shim.configure(|spec| {
        spec["linux"] = serde_json::json!({"namespaces": [{"type": "network"}]});
    });
    let broker = shim.create().unwrap();
    assert_ne!(namespace(&broker), namespace(&"self"));
    let lo = Command::new("nsenter")
        .arg(format!("--net=/proc/{broker}/ns/net"))
        .args(["ip", "-o", "link", "show", "lo"])
        .output()
        .unwrap();
    let lo = String::from_utf8_lossy(&lo.stdout);
    assert!(lo.contains(",UP"), "{lo}");
    shim.start("").unwrap();
    shim.wait_output("c.out", "child\n");
    shim.kill_and_finish(broker);
}

fn a_created_container_is_deleted_with_its_broker(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let pid = shim.create().unwrap();
    // The first server must have accepted the connection before containerd restarts.
    assert_eq!(shim.events(1), ["/tasks/create c"]);
    let socket = shim.dir.path().join("events.sock");
    std::fs::remove_file(&socket).unwrap();
    let replacement = event_server(&socket, shim.events.clone());
    std::mem::replace(&mut shim.event_server, replacement).shutdown();
    let image = match backend {
        Backend::Userland => "rootfs.tar",
        Backend::Vm | Backend::CloudHypervisor => "payload.tar",
    };
    assert!(shim.state_dir().join(image).exists());
    shim.finish(pid);
    assert_eq!(
        shim.events(3),
        [
            "/tasks/create c",
            "/tasks/exit c 137",
            "/tasks/delete c 137"
        ]
    );
    assert_eq!(shim.output("c.out"), "");
}

fn sigterm_ends_the_daemon_with_a_running_container(backend: Backend) {
    use std::os::unix::process::ExitStatusExt as _;
    let mut shim = Shim::launch(backend, &process(&["guest", "root", "wait"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    shim.wait_output("c.out", "up=0\n");
    let members = group_members(pid);
    let daemon = rustix::process::Pid::from_raw(shim.daemon.id().try_into().unwrap()).unwrap();
    rustix::process::kill_process(daemon, rustix::process::Signal::TERM).unwrap();
    wait_until("the daemon ignored SIGTERM", || {
        shim.daemon.try_wait().unwrap().is_some()
    });
    assert_eq!(shim.daemon.wait().unwrap().signal(), Some(libc::SIGTERM));
    wait_until("the broker's group outlived the daemon", || members() == 0);
    assert_eq!(shim.delete_action(), 137);
    assert!(!shim.state_dir().exists());
}

fn the_broker_group_dies_with_the_daemon(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    shim.record_poststop();
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    shim.wait_output("c.out", "child\n");
    let members = group_members(pid);
    // The guardian, the broker and its runners; the guardian, vhost-device-vsock and QEMU; or the
    // guardian and Cloud Hypervisor.
    let expected = match backend {
        Backend::Userland => 4..usize::MAX,
        Backend::Vm => 3..4,
        Backend::CloudHypervisor => 2..3,
    };
    assert!(expected.contains(&members()), "{}", members());
    shim.daemon.kill().unwrap();
    shim.daemon.wait().unwrap();
    wait_until("the broker's group outlived the daemon", || members() == 0);
    assert_eq!(shim.delete_action(), 137);
    assert!(!shim.state_dir().exists());
    // The `delete` action ran the `poststop` hook.
    let state: serde_json::Value = serde_json::from_str(&shim.output("poststop")).unwrap();
    assert_eq!(
        (&state["status"], &state["pid"]),
        (&"stopped".into(), &0.into())
    );
}

/// Writes the executable `#!/bin/sh` script `name` in the test's directory; returns its path.
fn script(shim: &Shim, name: &str, body: &str) -> String {
    let path = shim.path(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn hooks_run_on_the_host_with_the_state(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let dir = shim.dir.path().display().to_string();
    // `hook <stage> <seconds>` keeps its state, and notes when it starts and ends.
    let hook = script(
        &shim,
        "hook",
        &format!("cat > {dir}/$1\necho $1 >> {dir}/order\nsleep $2\necho $1 end >> {dir}/order\n"),
    );
    let fail = script(
        &shim,
        "fail",
        &format!(
            "cat > {dir}/$1\necho boom >&2\nhead -c 5000000 /dev/zero | tr '\\0' x >&2\nexit 1\n"
        ),
    );
    let hooks = |path: &str, name: &str, seconds: u32| serde_json::json!([{"path": path, "args": ["hook", name, seconds.to_string()], "timeout": 30}]);
    // A failing `createRuntime` hook fails `Create`, which ends the broker and runs `poststop`.
    shim.configure(|spec| {
        spec["hooks"] = serde_json::json!({
            "createRuntime": hooks(&fail, "failed", 0),
            "poststop": hooks(&hook, "poststop", 0),
        });
    });
    let error = shim.create().unwrap_err();
    assert_eq!(code(&error), Code::INTERNAL);
    let ttrpc::Error::RpcStatus(status) = error else {
        unreachable!()
    };
    // Its stderr, escaped and bounded, so that the error fits in a message.
    let stderr = format!(r#"stderr "boom\n{}""#, "x".repeat(4091));
    assert!(status.message.ends_with(&stderr), "{status:?}");
    let failed: serde_json::Value = serde_json::from_str(&shim.output("failed")).unwrap();
    assert!(is_gone(failed["pid"].as_u64().unwrap().try_into().unwrap()));
    assert!(!shim.state_dir().exists());
    assert_eq!(shim.output("order"), "poststop\npoststop end\n");
    std::fs::remove_file(shim.path("order")).unwrap();
    shim.configure(|spec| {
        spec["hooks"] = serde_json::json!({
            "createRuntime": hooks(&hook, "createRuntime", 1),
            "poststart": hooks(&hook, "poststart", 1),
            "poststop": hooks(&hook, "poststop", 0),
        });
    });
    let started = |stage: &str| shim.output("order").contains(&format!("{stage}\n"));
    let pid = std::thread::scope(|scope| {
        let create = scope.spawn(|| shim.create().unwrap());
        wait_until("no createRuntime hook", || started("createRuntime"));
        // containerd's `delete` action leaves a live daemon's state alone, and runs no hook.
        shim.delete_action();
        assert!(shim.state_dir().exists());
        // `Shutdown` waits for `Create`, and then finds a container.
        shim.shutdown();
        assert_eq!(shim.output("order"), "createRuntime\ncreateRuntime end\n");
        create.join().unwrap()
    });
    std::thread::scope(|scope| {
        let start = scope.spawn(|| shim.start("").unwrap());
        wait_until("no poststart hook", || started("poststart"));
        // The init exits at once, but its `Delete` waits for `poststart`.
        assert_eq!(shim.wait(""), 0);
        shim.delete("").unwrap();
        start.join().unwrap();
    });
    shim.finish_deleted(pid);
    assert_eq!(
        shim.output("order"),
        "createRuntime\ncreateRuntime end\npoststart\npoststart end\npoststop\npoststop end\n"
    );
    assert_eq!(
        shim.events(4),
        [
            "/tasks/create c",
            "/tasks/start c",
            "/tasks/exit c 0",
            "/tasks/delete c 0"
        ]
    );
    // A stopped container has no pid.
    for (stage, status, pid) in [
        ("createRuntime", "creating", pid),
        ("poststart", "running", pid),
        ("poststop", "stopped", 0),
    ] {
        let state: serde_json::Value = serde_json::from_str(&shim.output(stage)).unwrap();
        assert_eq!(state["id"], "c");
        assert_eq!(state["pid"], pid);
        assert_eq!(state["bundle"], shim.bundle.to_str().unwrap());
        assert_eq!(state["status"], status);
    }
}

fn a_logging_program_gets_the_output(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    // Ready once `$2.go` exists.
    script(
        &shim,
        "logging program",
        "echo $$ > \"$2.pid\"\nwhile [ ! -e \"$2.go\" ]; do sleep 0.01; done\nexec 5>&-\n\
         printf '[%s]' \"$@\" > \"$2.args\"\nenv > \"$2.env\"\n\
         cat <&3 > \"$2.out\" &\ncat <&4 > \"$2.err\"\nwait\nexec sleep 30\n",
    );
    let uri = format!(
        "binary://{}?log={}&a+b=c%2Bd",
        shim.path("logging%20program"),
        shim.path("log").replace('/', "%2F")
    );
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let request = ExecProcessRequest {
        stdout: uri.clone(),
        stderr: uri,
        ..exec_request("e1", &["guest", "exit", "0"])
    };
    shim.client.exec(deadline(), &request).unwrap();
    std::thread::scope(|scope| {
        let start = scope.spawn(|| shim.start("e1"));
        wait_until("no logging program", || !shim.output("log.pid").is_empty());
        // The program may call the shim before it is ready.
        let connect = ConnectRequest {
            id: "c".to_owned(),
            ..Default::default()
        };
        let connected = shim.client.connect(deadline(), &connect).unwrap();
        assert_eq!(connected.task_pid, pid);
        std::fs::write(shim.path("log.go"), "").unwrap();
        assert_eq!(start.join().unwrap().unwrap(), pid);
    });
    assert_eq!(shim.wait("e1"), 0);
    // Past the drain's timeout, `Delete` ends it and reaps it; it read everything before.
    let logger: u32 = shim.output("log.pid").trim().parse().unwrap();
    shim.delete("e1").unwrap();
    assert!(stat_fields(logger).is_none());
    assert!(shim.output("log.out").contains("argv[0]=[guest]\n"));
    assert_eq!(shim.output("log.err"), "stderr\n");
    let args = format!("[log][{}][a b][c+d]", shim.path("log"));
    assert_eq!(shim.output("log.args"), args);
    let env = shim.output("log.env");
    let env: Vec<&str> = env.lines().collect();
    assert!(env.contains(&"CONTAINER_ID=c"), "{env:?}");
    assert!(env.contains(&"CONTAINER_NAMESPACE=litebox-test"), "{env:?}");
    assert!(
        !env.iter().any(|entry| entry.starts_with("LITEBOX_")),
        "{env:?}"
    );
    shim.kill_and_finish(pid);
}

fn the_delete_action_finishes_a_delete_cut_short(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    shim.record_poststop();
    // It notes `SIGTERM` and goes on: `Delete` waits 13 s for it.
    let logger = script(
        &shim,
        "logger",
        "trap 'echo > \"$2.term\"' TERM\necho $$ > \"$2.pid\"\nexec 5>&-\n\
         cat <&3 >/dev/null &\ncat <&4 >/dev/null\nwait\nwhile :; do sleep 1; done\n",
    );
    let uri = format!("binary://{logger}?log={}", shim.path("log"));
    shim.create_by(|request| {
        request.stdout.clone_from(&uri);
        request.stderr = uri;
    })
    .unwrap();
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0);
    let daemon = rustix::process::Pid::from_raw(shim.daemon.id().try_into().unwrap()).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| shim.delete(""));
        // While `Delete` ends the logging program, after it stopped the broker.
        shim.wait_output("log.term", "\n");
        rustix::process::kill_process(daemon, rustix::process::Signal::KILL).unwrap();
    });
    shim.daemon.wait().unwrap();
    let logger = shim.output("log.pid").trim().parse().unwrap();
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(logger).unwrap(),
        rustix::process::Signal::KILL,
    )
    .unwrap();
    assert_eq!(shim.delete_action(), 137);
    assert!(!shim.state_dir().exists());
    let state: serde_json::Value = serde_json::from_str(&shim.output("poststop")).unwrap();
    assert_eq!(state["status"], "stopped");
}

/// containerd kills the `delete` action after 5 s, and runs it again only once it reloads.
fn a_cleanup_that_outlasts_the_delete_action_goes_on(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let hook = script(&shim, "hook", "sleep 6\ncat > \"$1\"\n");
    let state = shim.path("poststop");
    shim.configure(|spec| {
        spec["hooks"] = serde_json::json!({"poststop": [{"path": hook, "args": ["hook", state]}]});
    });
    shim.create().unwrap();
    shim.daemon.kill().unwrap();
    shim.daemon.wait().unwrap();
    let started = Instant::now();
    let output = shim.delete_action_command().output().unwrap();
    assert!(started.elapsed() < Duration::from_secs(5), "{output:?}");
    // Failed, so that containerd keeps the bundle.
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("the cleanup goes on"),
        "{output:?}"
    );
    wait_until("the poststop hook did not run", || {
        std::fs::read_to_string(&state)
            .is_ok_and(|state| serde_json::from_str::<serde_json::Value>(&state).is_ok())
    });
    assert!(!shim.state_dir().exists());
    assert_eq!(shim.delete_action(), 137);
}

fn a_broker_that_dies_before_start_stops_the_init(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let pid = shim.create().unwrap();
    let broker = rustix::process::Pid::from_raw(pid.try_into().unwrap()).unwrap();
    rustix::process::kill_process(broker, rustix::process::Signal::KILL).unwrap();
    wait_until("the init did not stop", || {
        shim.state("") == (Status::STOPPED, 255)
    });
    assert_eq!(shim.wait(""), 255);
    shim.finish(pid);
    assert_eq!(
        shim.events(3),
        [
            "/tasks/create c",
            "/tasks/exit c 255",
            "/tasks/delete c 255"
        ]
    );
}

fn a_dead_vsock_device_stops_the_broker() {
    let mut shim = Shim::launch(Backend::Vm, &process(&["guest", "exit", "0"]));
    shim.record_poststop();
    let pid = shim.create().unwrap();
    let members = group_members(pid);
    let group = stat_fields(pid).unwrap()[2].parse().unwrap();
    // Its command name, truncated.
    let device = processes_with(2, group)
        .into_iter()
        .find(|&member| {
            std::fs::read_to_string(format!("/proc/{member}/comm"))
                .is_ok_and(|comm| comm == "vhost-device-vs\n")
        })
        .expect("the guardian's vhost-device-vsock");
    let device = rustix::process::Pid::from_raw(device.try_into().unwrap()).unwrap();
    rustix::process::kill_process(device, rustix::process::Signal::KILL).unwrap();
    wait_until("the init did not stop", || {
        shim.state("") == (Status::STOPPED, 255)
    });
    wait_until("the broker's group outlived its vsock device", || {
        members() == 0
    });
    assert_eq!(shim.wait(""), 255);
    shim.finish(pid);
    let state: serde_json::Value = serde_json::from_str(&shim.output("poststop")).unwrap();
    assert_eq!(state["status"], "stopped");
}

/// A VM whose vsock device starts after the shim's 30 s for the guest service to listen, here as
/// QEMU starts late, still starts: its boot has no deadline.
fn a_vm_that_boots_late_starts() {
    let wrapper = tempfile::tempdir().unwrap();
    let qemu = wrapper.path().join("qemu");
    std::fs::write(
        &qemu,
        "#!/bin/sh\nsleep 35\nexec qemu-system-x86_64 \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&qemu, std::fs::Permissions::from_mode(0o755)).unwrap();
    let env = [("LITEBOX_QEMU", qemu.to_str().unwrap())];
    let mut shim = Shim::launch_as(Backend::Vm, &process(&["guest", "exit", "0"]), &env, 0);
    let created = Instant::now();
    let pid = shim.create().unwrap();
    assert!(created.elapsed() > Duration::from_secs(35));
    assert_eq!(shim.start("").unwrap(), pid);
    assert_eq!(shim.wait(""), 0);
    shim.finish(pid);
}

fn a_broker_that_dies_stops_created_execs_and_refuses_more(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    // An exec whose unread output fills its FIFO: its exit, and so the init's, waits 5 s for it.
    let fifo = shim.start_to_fifo("e0", &["guest", "lines", "50000"]);
    let flags = rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::NONBLOCK;
    let probe = rustix::fs::open(&fifo, flags, rustix::fs::Mode::empty()).unwrap();
    // Full once no page of its buffer is free, and the shim's writes wait (smaller ones, merged
    // into the last page, may still fit).
    wait_until("e0's FIFO did not fill", || {
        let mut fds = [rustix::event::PollFd::new(
            &probe,
            rustix::event::PollFlags::OUT,
        )];
        let now = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        rustix::event::poll(&mut fds, Some(&now)) == Ok(0)
    });
    shim.exec("e1", &["guest", "exit", "0"], "", false).unwrap();
    let broker = rustix::process::Pid::from_raw(pid.try_into().unwrap()).unwrap();
    rustix::process::kill_process(broker, rustix::process::Signal::KILL).unwrap();
    assert_eq!(shim.wait("e1"), 255);
    let late = shim.exec("e2", &["guest", "exit", "0"], "", false);
    assert_eq!(code(&late.unwrap_err()), Code::FAILED_PRECONDITION);
    assert_eq!(shim.wait(""), 255);
    shim.finish(pid);
}

// Userland only: the VM's guest service, its init, ends only with the VM.
#[test]
fn a_dead_guest_service_stops_the_broker() {
    let mut shim = Shim::launch(Backend::Userland, &process(&["guest", "family"]));
    let pid = shim.create().unwrap();
    let members = group_members(pid);
    // The guest service's and, once created, the container's init process's.
    let [first, second] = processes_with(1, pid)[..] else {
        panic!("the broker has runners other than the guest service's and the init's")
    };
    // The earlier one: `starttime`, after the pid and the command.
    let started = |pid| stat_fields(pid).unwrap()[19].parse::<u64>().unwrap();
    let service = if started(first) <= started(second) {
        first
    } else {
        second
    };
    shim.start("").unwrap();
    shim.wait_output("c.out", "child\n");
    let service = rustix::process::Pid::from_raw(service.try_into().unwrap()).unwrap();
    rustix::process::kill_process(service, rustix::process::Signal::KILL).unwrap();
    assert_eq!(shim.wait(""), 255);
    assert_eq!(members(), 0);
    shim.finish(pid);
}

/// Neither the init, whose PID namespace has it as process 1, nor an exec process, in the guest
/// service's namespace for now.
fn the_container_cannot_kill_the_guest_service(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "kill-service"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    shim.wait_output("c.out", "sent 1\n");
    shim.exec("e1", &["guest", "kill-service"], "", false)
        .unwrap();
    shim.start("e1").unwrap();
    shim.wait_output("e1.out", "sent 1\n");
    assert_eq!(shim.run("e2", &["guest", "exit", "5"]).0, 5);
    shim.kill("e1", 9, false).unwrap();
    assert_eq!(shim.wait("e1"), 137);
    shim.delete("e1").unwrap();
    shim.kill_and_finish(pid);
}

/// Stops the guest service of the broker `pid`, then checks that `Start` of `exec_id` fails after
/// the shim's 30 s.
fn start_unanswered(shim: &Shim, pid: u32, exec_id: &str) {
    let stopped = match shim.backend {
        Backend::Userland => processes_with(1, pid),
        Backend::Vm | Backend::CloudHypervisor => vec![pid],
    };
    assert_ne!(stopped.len(), 0, "the broker has no runners");
    for process in stopped {
        let process = rustix::process::Pid::from_raw(process.try_into().unwrap()).unwrap();
        rustix::process::kill_process(process, rustix::process::Signal::STOP).unwrap();
    }
    let request = StartRequest {
        id: "c".to_owned(),
        exec_id: exec_id.to_owned(),
        ..Default::default()
    };
    let started = Instant::now();
    let patient = context::with_timeout(i64::try_from((TIMEOUT * 2).as_nanos()).unwrap());
    let error = shim.client.start(patient, &request).unwrap_err();
    let elapsed = started.elapsed();
    let expected = Duration::from_secs(29)..Duration::from_secs(50);
    assert!(expected.contains(&elapsed), "{elapsed:?}: {error:?}");
}

fn a_guest_service_that_does_not_answer_is_taken_for_dead(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let pid = shim.create().unwrap();
    start_unanswered(&shim, pid, "");
    assert_eq!(shim.state(""), (Status::STOPPED, 255));
    shim.finish(pid);
    assert_eq!(
        shim.events(3),
        [
            "/tasks/create c",
            "/tasks/exit c 255",
            "/tasks/delete c 255"
        ]
    );
}

fn a_guest_service_that_does_not_answer_an_exec_is_taken_for_dead(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    shim.exec("e1", &["guest", "exit", "0"], "", false).unwrap();
    start_unanswered(&shim, pid, "e1");
    // The init's watcher saw the broker stop.
    assert_eq!(shim.wait(""), 255);
    shim.finish(pid);
    assert_eq!(
        shim.events(5),
        [
            "/tasks/create c",
            "/tasks/start c",
            "/tasks/exec-added e1",
            "/tasks/exit c 255",
            "/tasks/delete c 255"
        ]
    );
}

/// The VM's directory binds are bind mounts (see `vm/share.rs`), each host file system below them
/// too. Binds nest, and a later one covers those at or below it, as mounts do.
fn with_mount_privilege_binds_copy_files_and_serve_directories(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "family"]));
    let (hosts, resolv) = (shim.path("hosts"), shim.path("resolv"));
    std::fs::write(&hosts, "hosts\n").unwrap();
    std::fs::write(&resolv, "nameserver 127.0.0.53\nnameserver 192.0.2.1\n").unwrap();
    let read_only = shim.path("read-only");
    std::fs::create_dir(&read_only).unwrap();
    std::fs::write(shim.path("read-only/in"), "read-only\n").unwrap();
    std::os::unix::fs::symlink("in", shim.path("read-only/link")).unwrap();
    std::fs::create_dir(shim.path("read-only/child")).unwrap();
    std::fs::write(shim.path("read-only/marker"), "parent\n").unwrap();
    std::fs::write(shim.path("read-only/child/marker"), "child\n").unwrap();
    // Another, with a file system mounted below it.
    let other = shim.path("other");
    let all = shim.dir.path().to_str().unwrap().to_owned();
    std::fs::create_dir_all(shim.path("other/inner")).unwrap();
    std::fs::write(shim.path("other/inner/covered"), "covered\n").unwrap();
    std::fs::create_dir(shim.path("other/covered")).unwrap();
    let flags = rustix::mount::MountFlags::empty();
    for dir in ["other/inner", "other/covered"] {
        rustix::mount::mount("tmpfs", shim.path(dir), "tmpfs", flags, c"").unwrap();
    }
    std::fs::write(shim.path("other/inner/mounted"), "mounted\n").unwrap();
    // A file, as runtimes mount `resolv.conf`.
    std::fs::write(shim.path("other/file"), "covered\n").unwrap();
    std::fs::write(shim.path("file-source"), "bound\n").unwrap();
    rustix::mount::mount_bind(shim.path("file-source"), shim.path("other/file")).unwrap();
    let (nested, replacement) = (shim.path("nested"), shim.path("replacement"));
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(shim.path("nested/n"), "nested\n").unwrap();
    std::fs::create_dir(&replacement).unwrap();
    std::fs::write(shim.path("replacement/replaced"), "replaced\n").unwrap();
    std::fs::create_dir(shim.path("replacement/child")).unwrap();
    std::fs::write(shim.path("replacement/child/n"), "covering\n").unwrap();
    // One the host moves once the container runs.
    std::fs::create_dir_all(shim.path("other/deep/m")).unwrap();
    std::fs::write(shim.path("other/deep/m/covered"), "covered\n").unwrap();
    rustix::mount::mount("tmpfs", shim.path("other/deep/m"), "tmpfs", flags, c"").unwrap();
    std::fs::write(shim.path("other/deep/m/moved"), "moved\n").unwrap();
    // Without mounts, the spec's root, here outside the bundle, is the image; `rootfs` is unused.
    let image = shim.path("image");
    std::fs::rename(shim.bundle.join("rootfs"), &image).unwrap();
    shim.configure(|spec| {
        spec["root"]["path"] = image.into();
        spec["mounts"].as_array_mut().unwrap().extend([
            serde_json::json!({"destination": "/etc/hosts", "type": "bind", "source": hosts, "options": ["rbind", "ro"]}),
            serde_json::json!({"destination": "/etc/resolv.conf", "type": "bind", "source": resolv}),
            // Beneath `/bin -> usr/bin`: served at `/usr/bin/ro`.
            serde_json::json!({"destination": "/bin/ro", "type": "bind", "source": read_only, "options": ["rbind", "ro"]}),
            serde_json::json!({"destination": "/srv/other", "type": "bind", "source": other, "options": ["rbind", "ro"]}),
            // The state root's directory, and so the VM's share.
            serde_json::json!({"destination": "/srv/all", "type": "bind", "source": all, "options": ["rbind", "ro"]}),
            // Over a host mount, and where the host has nothing.
            serde_json::json!({"destination": "/srv/other/covered", "type": "bind", "source": replacement, "options": ["rbind", "ro"]}),
            serde_json::json!({"destination": "/srv/other/nested", "type": "bind", "source": nested, "options": ["rbind", "ro"]}),
            // Covered by the next.
            serde_json::json!({"destination": "/srv/early/child", "type": "bind", "source": nested, "options": ["rbind", "ro"]}),
            serde_json::json!({"destination": "/srv/early", "type": "bind", "source": replacement, "options": ["rbind", "ro"]}),
        ]);
    });
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let (status, output) = shim.run(
        "e1",
        &[
            "guest",
            "read",
            "/bin/sh",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/bin/ro/in",
            "/usr/bin/ro/in",
            "/srv/other/inner/mounted",
            "/srv/other/file",
            "/srv/other/covered/replaced",
            "/srv/other/nested/n",
            "/srv/early/child/n",
        ],
    );
    assert_eq!(status, 0, "{output}");
    let expected = "link=/bin/guest\nhosts\nnameserver 192.0.2.1\n\
                    # Added by the LiteBox shim: IPv4 only, for glibc.\noptions no-aaaa\n\
                    read-only\nread-only\nmounted\nbound\nreplaced\nnested\ncovering\n";
    assert!(output.ends_with(expected), "{output}");
    // A symlink in a directory bind, read and followed.
    let (status, output) = shim.run("e2", &["guest", "read", "/bin/ro/link", "/bin/ro/link"]);
    assert_eq!(status, 0, "{output}");
    assert!(output.ends_with("link=in\nread-only\n"), "{output}");
    // Relative to a directory in the bind: its parent's file, its own, and out of the bind and back.
    for (exec_id, dir, path, expected) in [
        ("e5", "/bin/ro/child", "../marker", "parent\n"),
        ("e6", "/bin/ro/child", "marker", "child\n"),
        ("e7", "/bin/ro", "../ro/in", "read-only\n"),
    ] {
        let (status, output) = shim.run(exec_id, &["guest", "readat", dir, path]);
        assert_eq!(status, 0, "{output}");
        assert!(output.ends_with(expected), "{dir} {path}: {output}");
    }
    // A read-only directory bind refuses changes, of its files and of its entries.
    for (exec_id, path) in [("e3", "/bin/ro/in"), ("e4", "/usr/bin/ro/out")] {
        let (status, output) = shim.run(exec_id, &["guest", "write", path, "from the guest"]);
        assert_eq!(status, 51, "{output}");
        assert!(
            output.ends_with("write: Read-only file system\n"),
            "{output}"
        );
    }
    let entries: Vec<_> = std::fs::read_dir(&read_only).unwrap().collect();
    assert_eq!(entries.len(), 4);
    assert_eq!(shim.output("read-only/in"), "read-only\n");
    // The moved mount, not what it covers, as the mount tree has it.
    std::fs::rename(shim.path("other/deep"), shim.path("other/moved")).unwrap();
    // Not the share, in which the first bind is staged.
    let staged = format!("/srv/all/state/{NAMESPACE}/c/share/0/in");
    let (status, output) = shim.run(
        "e10",
        &["guest", "read", "/bin/sh", "/srv/all/read-only/in"],
    );
    assert_eq!(status, 0, "{output}");
    let (status, output) = shim.run("e11", &["guest", "read", "/bin/sh", &staged]);
    assert_eq!(status, 82, "{output}");
    let moved = "/srv/other/moved/m/moved";
    let (status, output) = shim.run("e9", &["guest", "read", "/bin/sh", moved]);
    assert_eq!(status, 0, "{output}");
    assert!(output.ends_with("link=/bin/guest\nmoved\n"), "{output}");
    shim.kill_and_finish(pid);
    let detach = rustix::mount::UnmountFlags::DETACH;
    for dir in [
        "other/inner",
        "other/file",
        "other/covered",
        "other/moved/m",
    ] {
        rustix::mount::unmount(shim.path(dir), detach).unwrap();
    }
}

/// The VM checks a bind nested in a directory bind against what `virtiofsd` exports, which lacks the
/// source's unbindable mounts, and the userland broker against the host's files, which it serves.
fn with_mount_privilege_nested_binds_are_checked_as_served(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let (data, nested) = (shim.path("data"), shim.path("nested"));
    std::fs::create_dir_all(shim.path("data/u")).unwrap();
    std::os::unix::fs::symlink("elsewhere", shim.path("data/u/s")).unwrap();
    std::fs::create_dir(&nested).unwrap();
    let flags = rustix::mount::MountFlags::empty();
    rustix::mount::mount("tmpfs", shim.path("data/u"), "tmpfs", flags, c"").unwrap();
    let unbindable = rustix::mount::MountPropagationFlags::UNBINDABLE;
    rustix::mount::mount_change(shim.path("data/u"), unbindable).unwrap();
    std::fs::create_dir(shim.path("data/u/s")).unwrap();
    let bind = |destination: &str, source: &str| serde_json::json!({"destination": destination, "type": "bind", "source": source, "options": ["rbind", "ro"]});
    let config = std::fs::read(shim.bundle.join("config.json")).unwrap();
    let binds = [
        bind("/srv/data", &data),
        bind("/srv/data/u/s/inner", &nested),
    ];
    shim.configure(|spec| spec["mounts"].as_array_mut().unwrap().extend(binds));
    if backend != Backend::Userland {
        // A symlink there, below the left-out tmpfs.
        assert_eq!(code(&shim.create().unwrap_err()), Code::UNIMPLEMENTED);
        std::fs::write(shim.bundle.join("config.json"), &config).unwrap();
        let parent = bind("/srv/data", &data);
        shim.configure(|spec| spec["mounts"].as_array_mut().unwrap().push(parent));
    }
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0);
    shim.finish(pid);
    rustix::mount::unmount(shim.path("data/u"), rustix::mount::UnmountFlags::DETACH).unwrap();
}

fn with_mount_privilege_a_writable_directory_bind_takes_the_guest_s_writes(backend: Backend) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut shim = Shim::launch(
        backend,
        &process(&["guest", "write", "/data/sub/new", "written"]),
    );
    let (data, input) = (shim.path("data"), shim.path("input"));
    for dir in [&data, &input] {
        std::fs::create_dir(dir).unwrap();
    }
    // As runc, the working directory and a nested bind's missing mount point are made in it.
    let binds = [
        serde_json::json!({"destination": "/data", "type": "bind", "source": data}),
        serde_json::json!({"destination": "/data/sub/input", "type": "bind", "source": input, "options": ["rbind", "ro"]}),
    ];
    shim.configure(|spec| {
        spec["mounts"].as_array_mut().unwrap().extend(binds);
        spec["process"]["cwd"] = "/data/work".into();
    });
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0, "{}", shim.output("c.out"));
    assert_eq!(shim.output("data/sub/new"), "written");
    // The guest's modes, whatever the broker's umask.
    let mode = |path: &str| {
        let metadata = std::fs::metadata(shim.path(path)).unwrap();
        metadata.permissions().mode() & 0o7777
    };
    for (path, expected) in [
        ("data/sub/new", 0o644),
        ("data/sub", 0o755),
        ("data/work", 0o755),
    ] {
        assert_eq!(mode(path), expected, "{path}");
    }
    shim.finish(pid);
}

/// What the shim makes in a writable bind is the broker's user's, who makes more there; in a
/// set-group-ID directory of a group the user lacks, all keep the group and the bit.
fn with_litebox_user_directories_made_in_a_writable_bind_are_that_user_s(backend: Backend) {
    use std::os::unix::fs::MetadataExt as _;
    let env = [("LITEBOX_USER", "4242:4243")];
    let process = process(&["guest", "mkdir", "/data/sub/made"]);
    let mut shim = Shim::launch_as(backend, &process, &env, 0o022);
    // The user traverses it to the broker, the bind and the state root.
    std::fs::set_permissions(shim.dir.path(), std::fs::Permissions::from_mode(0o711)).unwrap();
    let (data, input) = (shim.path("data"), shim.path("input"));
    for dir in [&data, &input] {
        std::fs::create_dir(dir).unwrap();
    }
    std::os::unix::fs::chown(&data, Some(4242), Some(4244)).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o2775)).unwrap();
    let binds = [
        serde_json::json!({"destination": "/data", "type": "bind", "source": data}),
        serde_json::json!({"destination": "/data/sub/input", "type": "bind", "source": input, "options": ["rbind", "ro"]}),
    ];
    shim.configure(|spec| {
        spec["mounts"].as_array_mut().unwrap().extend(binds);
        spec["process"]["cwd"] = "/data/work".into();
    });
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0, "{}", shim.output("c.out"));
    for path in ["data/sub", "data/work", "data/sub/made"] {
        let metadata = std::fs::metadata(shim.path(path)).unwrap();
        let found = (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777);
        assert_eq!(found, (4242, 4244, 0o2755), "{path}");
    }
    shim.finish(pid);
}

fn a_container_with_a_small_memory_limit_runs(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "3"]));
    // The VM takes the limit besides its own memory.
    shim.configure(|spec| {
        spec["linux"]["resources"] = serde_json::json!({"memory": {"limit": 16 << 20}});
    });
    let pid = shim.create().unwrap();
    assert_eq!(shim.start("").unwrap(), pid);
    assert_eq!(shim.wait(""), 3);
    shim.finish(pid);
}

/// QEMU's `-smp` is the CPU quota's, at most the host's CPUs, and it takes KVM, falling back to TCG.
fn qemu_takes_the_cpu_quota_and_prefers_kvm() {
    let mut shim = Shim::launch(Backend::Vm, &process(&["guest", "exit", "0"]));
    shim.configure(|spec| {
        spec["annotations"] = serde_json::json!({"io.litebox.intercept.outbound": "15001"});
        spec["linux"]["resources"] = serde_json::json!({
            "cpu": {"quota": 50_000, "period": 200_000},
            "unified": {"cpu.max": "200000 100000"}
        });
    });
    let qemu = shim.create().unwrap();
    let command_line = std::fs::read(format!("/proc/{qemu}/cmdline")).unwrap();
    let args: Vec<&[u8]> = command_line.split(|byte| *byte == 0).collect();
    let option = |name: &[u8]| {
        args.iter()
            .position(|arg| *arg == name)
            .map(|index| String::from_utf8_lossy(args[index + 1]))
    };
    let host = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    assert_eq!(option(b"-smp").as_deref(), Some(&*2.min(host).to_string()));
    let accel: &[&[u8]] = &[b"-accel", b"kvm", b"-accel", b"tcg"];
    assert!(args.windows(4).any(|window| window == accel), "{args:?}");
    // Interception alone needs no network device.
    assert_eq!(option(b"-netdev"), None, "{args:?}");
    assert_eq!(shim.start("").unwrap(), qemu);
    assert_eq!(shim.wait(""), 0);
    shim.finish(qemu);
}

/// Answers the request of `server`'s first client, until its end, with the request and "-pong".
fn serve_once(server: std::net::TcpListener) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut client, _) = server.accept().unwrap();
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut request = String::new();
        client.read_to_string(&mut request).unwrap();
        client
            .write_all(format!("{request}-pong").as_bytes())
            .unwrap();
    })
}

/// UDP datagrams longer than an Ethernet frame reach the namespace and come back.
fn udp_datagrams_longer_than_a_frame_cross_whole(backend: Backend) {
    let echo = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    // A burst of copies, more than the guest's device takes at once: some may be dropped, but none
    // cut short.
    let echo = std::thread::spawn(move || {
        let mut buffer = vec![0; 65536];
        let (size, from) = echo.recv_from(&mut buffer).unwrap();
        for _ in 0..64 {
            echo.send_to(&buffer[..size], from).unwrap();
        }
        size
    });
    let process = process(&["guest", "udp-size", &port.to_string(), "9000"]);
    let mut shim = Shim::launch(backend, &process);
    shim.configure(|spec| {
        spec["annotations"] =
            serde_json::json!({"io.litebox.egress.udp": format!("10.0.2.1/32:{port}")});
    });
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    assert_eq!(shim.wait(""), 0, "{}", shim.output("c.out"));
    let output = shim.output("c.out");
    let received: Vec<&str> = (output.lines())
        .filter(|line| line.starts_with("udp="))
        .collect();
    assert!(
        !received.is_empty() && received.iter().all(|line| *line == "udp=9000"),
        "{output}"
    );
    assert_eq!(echo.join().unwrap(), 9000);
    shim.finish(pid);
}

/// As 10.0.2.1: a TCP server, a closed port, which refuses the guest, and two UDP servers, which
/// one guest socket reaches both.
fn the_guest_reaches_the_namespace_s_loopback_as_far_as_egress_rules_allow(backend: Backend) {
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = server.local_addr().unwrap().port();
    // Bound, without listening: refused, and nobody else's.
    let closed_socket = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        None,
    )
    .unwrap();
    rustix::net::bind(
        &closed_socket,
        &std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .unwrap();
    let closed =
        std::net::SocketAddrV4::try_from(rustix::net::getsockname(&closed_socket).unwrap())
            .unwrap()
            .port();
    // Connected elsewhere: refuses others' datagrams, and nobody else's.
    let closed_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    closed_udp.connect("127.0.0.1:9").unwrap();
    let closed_udp_port = closed_udp.local_addr().unwrap().port();
    // Half-closes as soon as it accepts.
    let server_first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let server_first_port = server_first.local_addr().unwrap().port();
    let server_first = std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        let (mut stream, _) = server_first.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream.write_all(b"hello").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut received = String::new();
        stream.read_to_string(&mut received).unwrap();
        received
    });
    // Listening, but not in the rules.
    let denied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = [(); 3].map(|()| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
    let udp_ports = udp
        .each_ref()
        .map(|socket| socket.local_addr().unwrap().port());
    let tcp_server = serve_once(server);
    // QEMU does not use the third (see below).
    let used = if backend == Backend::Vm { 2 } else { 3 };
    for socket in udp.into_iter().take(used) {
        std::thread::spawn(move || {
            let mut buffer = [0; 64];
            let (size, from) = socket.recv_from(&mut buffer).unwrap();
            let reply = [&buffer[..size], b"-pong"].concat();
            socket.send_to(&reply, from).unwrap();
        });
    }
    let mut shim = Shim::launch(backend, &process(&["guest", "pause"]));
    shim.configure(|spec| {
        spec["annotations"] = serde_json::json!({
            "io.litebox.egress.tcp": format!(
                "10.0.2.1/32:{tcp},10.0.2.1/32:{closed},10.0.2.1/32:{server_first_port}"
            ),
            "io.litebox.egress.udp": format!(
                "10.0.2.1/32:{},10.0.2.1/32:{},10.0.2.1/32:{},10.0.2.1/32:{closed_udp_port}",
                udp_ports[0], udp_ports[1], udp_ports[2]
            ),
        });
    });
    let pid = shim.create().unwrap();
    shim.start("").unwrap();
    let run = |id: &str, args: &[&str]| {
        shim.exec(id, args, "", false).unwrap();
        shim.start(id).unwrap();
        let code = shim.wait(id);
        let output = shim.output(&format!("{id}.out"));
        shim.delete(id).unwrap();
        (code, output)
    };
    let (code, output) = run("e1", &["guest", "tcp", &tcp.to_string()]);
    assert!(
        code == 0 && output.ends_with("tcp=[ping-pong]\n"),
        "{code} {output}"
    );
    tcp_server.join().unwrap();
    let (code, output) = run("e2", &["guest", "tcp", &closed.to_string()]);
    assert!(
        code == 71 && output.ends_with("connect: Connection refused\n"),
        "{code} {output}"
    );
    drop(closed_socket);
    let denied_port = denied.local_addr().unwrap().port().to_string();
    let (code, output) = run("e4", &["guest", "tcp", &denied_port]);
    assert!(
        code == 71 && output.ends_with("connect: Permission denied\n"),
        "{code} {output}"
    );
    denied.set_nonblocking(true).unwrap();
    assert_eq!(
        denied.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let (code, output) = run(
        "e5",
        &["guest", "tcp-server-first", &server_first_port.to_string()],
    );
    assert!(
        code == 0 && output.ends_with("tcp=[hello]\n"),
        "{code} {output}"
    );
    assert_eq!(server_first.join().unwrap(), "ping");
    let ports = udp_ports.map(|port| port.to_string());
    let (code, output) = run("e3", &["guest", "udp", &ports[0], &ports[1]]);
    assert_eq!(code, 0, "{output}");
    for port in &ports[..2] {
        assert!(
            output.contains(&format!("udp=[ping-pong] from {port}\n")),
            "{output}"
        );
    }
    // QEMU's NAT reports no ICMP errors, and may lose a datagram after one refused (see
    // `vm/qemu.rs`).
    if backend != Backend::Vm {
        let closed_udp_port = closed_udp_port.to_string();
        let (code, output) = run("e6", &["guest", "udp-connected", &closed_udp_port]);
        assert!(
            code == 0 && output.ends_with("recv: Connection refused\n"),
            "{code} {output}"
        );
        let (code, output) = run(
            "e7",
            &["guest", "udp-past-refused", &closed_udp_port, &ports[2]],
        );
        assert!(
            code == 0 && output.ends_with("udp=[ping-pong]\n"),
            "{code} {output}"
        );
    }
    drop(closed_udp);
    shim.kill("", 9, false).unwrap();
    assert_eq!(shim.wait(""), 137);
    shim.finish(pid);
}

fn refused_or_unsupported_specs_and_annotations_fail_create(backend: Backend) {
    let mut shim = Shim::launch(backend, &process(&["guest", "exit", "0"]));
    let config = std::fs::read(shim.bundle.join("config.json")).unwrap();
    let data = shim.path("data");
    std::fs::create_dir(&data).unwrap();
    let file = shim.path("file");
    std::fs::write(&file, "").unwrap();
    let fifo = shim.path("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let mut cases: Vec<(&str, serde_json::Value, Code)> = vec![
        ("hostname", "a".repeat(65).into(), Code::INVALID_ARGUMENT),
        (
            "hooks",
            serde_json::json!({"createContainer": [{"path": "/bin/true"}]}),
            Code::UNIMPLEMENTED,
        ),
        // A network namespace path that is no namespace, and blocks an open: a FIFO.
        (
            "linux",
            serde_json::json!({"namespaces": [{"type": "network", "path": fifo}]}),
            Code::FAILED_PRECONDITION,
        ),
        // Not supported yet: mounts of other types, file binds in a directory bind.
        (
            "mounts",
            serde_json::json!([{"destination": "/mnt", "type": "nfs", "source": "x"}]),
            Code::UNIMPLEMENTED,
        ),
        (
            "mounts",
            serde_json::json!([
                {"destination": "/d", "type": "bind", "source": data, "options": ["ro"]},
                {"destination": "/d/file", "type": "bind", "source": file, "options": ["ro"]},
            ]),
            Code::UNIMPLEMENTED,
        ),
        (
            "annotations",
            serde_json::json!({"io.litebox.egress.udp": "10.0.0.1/8:53"}),
            Code::INVALID_ARGUMENT,
        ),
        (
            "linux",
            serde_json::json!({"cgroupsPath": "/a/../b"}),
            Code::INVALID_ARGUMENT,
        ),
        (
            "linux",
            serde_json::json!({"cgroupsPath": "pod.slice:cri-containerd:"}),
            Code::INVALID_ARGUMENT,
        ),
        // No path holds a NUL.
        (
            "mounts",
            serde_json::json!([{"destination": "/a\0b", "type": "bind", "source": data, "options": ["ro"]}]),
            Code::INVALID_ARGUMENT,
        ),
    ];
    if backend != Backend::Userland {
        // The VMM would answer from another IP than the client sent to.
        cases.push((
            "annotations",
            serde_json::json!({"io.litebox.publish.udp": "20887:53"}),
            Code::UNIMPLEMENTED,
        ));
    }
    for (field, value, expected) in cases {
        shim.configure(|spec| spec[field] = value.clone());
        let failed = code(&shim.create().unwrap_err());
        assert_eq!(failed, expected, "{field}: {value}");
        std::fs::write(shim.bundle.join("config.json"), &config).unwrap();
    }
    if backend == Backend::Userland {
        // Guests bind the ports of a network namespace of the container's own directly.
        shim.configure(|spec| {
            spec["linux"] = serde_json::json!({"namespaces": [{"type": "network"}]});
            spec["annotations"] =
                serde_json::json!({"io.litebox.publish.tcp": "127.0.0.1:20881:80"});
        });
        assert_eq!(code(&shim.create().unwrap_err()), Code::INVALID_ARGUMENT);
        std::fs::write(shim.bundle.join("config.json"), &config).unwrap();
    }
    // An ID names the container's state directory: one of this namespace's, before anything is
    // touched.
    let namespace = shim.state_dir().with_file_name("");
    let others = [namespace.join("other"), namespace.join("../other")];
    for other in &others {
        std::fs::create_dir_all(other).unwrap();
        std::fs::write(other.join("mark"), "").unwrap();
    }
    let invalid = [
        "",
        ".",
        "..",
        "../other",
        "c/../other",
        "c\0",
        "..\\other",
        "C:",
    ];
    for id in invalid {
        let refused = shim
            .create_by(|request| id.clone_into(&mut request.id))
            .unwrap_err();
        assert_eq!(code(&refused), Code::INVALID_ARGUMENT, "{id:?}");
    }
    // As does the `delete` action, which no `Create` need precede.
    for id in ["../other", "c/../other"] {
        let output = shim.delete_action_command_of(id).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains("invalid container ID"),
            "{stderr}"
        );
    }
    for other in &others {
        assert!(other.join("mark").exists());
        std::fs::remove_dir_all(other).unwrap();
    }
    assert!(!shim.state_dir().exists());
    // Any of containerd's IDs, a Windows device name too, names state that is cleaned up.
    let earlier = namespace.join("aux");
    std::fs::create_dir(&earlier).unwrap();
    std::fs::write(earlier.join("mark"), "").unwrap();
    let output = shim.delete_action_command_of("aux").output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(!earlier.exists());
    // Not supported, as in Kata Containers: checkpoints.
    let refused = shim
        .create_by(|request| request.checkpoint = shim.path("checkpoint"))
        .unwrap_err();
    assert_eq!(code(&refused), Code::UNIMPLEMENTED);
    assert!(!shim.state_dir().exists());
    // A missing broker, or VM kernel, fails at once.
    let link = shim.path(backend.broker_program());
    let program = std::fs::read_link(&link).unwrap();
    std::fs::remove_file(&link).unwrap();
    assert_eq!(code(&shim.create().unwrap_err()), Code::INTERNAL);
    assert!(!shim.state_dir().exists());
    std::os::unix::fs::symlink(program, &link).unwrap();
    // A live daemon of an earlier container with this ID keeps its state locked, and the state.
    let earlier = shim.state_dir();
    std::fs::create_dir(&earlier).unwrap();
    std::fs::write(earlier.join("mark"), "").unwrap();
    let lock = File::open(&earlier).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    assert_eq!(code(&shim.create().unwrap_err()), Code::FAILED_PRECONDITION);
    assert!(earlier.join("mark").exists());
    drop(lock);
    // Other namespaces' paths are ignored; an init that cannot start ends the container.
    shim.configure(|spec| {
        spec["process"]["args"] = serde_json::json!(["/no/such/program"]);
        spec["linux"] =
            serde_json::json!({"namespaces": [{"type": "pid", "path": "/proc/1/ns/pid"}]});
    });
    let pid = shim.create().unwrap();
    let members = group_members(pid);
    assert_eq!(code(&shim.start("").unwrap_err()), Code::INVALID_ARGUMENT);
    assert_eq!(shim.wait(""), 127);
    assert_eq!(members(), 0);
    shim.finish(pid);
}
