// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The shim's `containerd.task.v2.Task` service. A daemon serves one container, or a CRI pod's (see
//! `start_shim`), whose processes the guest service runs: the init process (exec ID "") and exec
//! processes, which the guest service knows by the container's ID and IDs the shim never reuses. A
//! pod's containers share its sandbox's broker, whose pod archive holds the sandbox's root; each
//! application container's is an image that the broker serves (see [`StateDir::images`]). Every
//! process's pid is the broker's host pid (the VMM's for the VM). Each event is queued at the
//! change it reports, under the state's lock, or for `TaskDelete` under the lifecycle's, so that
//! events leave in order.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, mpsc};
use std::time::{Duration, Instant, SystemTime};

use containerd_shim::api::{
    CheckpointTaskRequest, CloseIORequest, ConnectRequest, ConnectResponse, CreateTaskRequest,
    CreateTaskResponse, DeleteRequest, DeleteResponse, Empty, ExecProcessRequest, KillRequest,
    PauseRequest, PidsRequest, PidsResponse, ResizePtyRequest, ResumeRequest, ShutdownRequest,
    StartRequest, StartResponse, StateRequest, StateResponse, StatsRequest, StatsResponse, Status,
    UpdateTaskRequest, WaitRequest, WaitResponse,
};
use containerd_shim::protos::events::task::{
    TaskCreate, TaskDelete, TaskExecAdded, TaskExecStarted, TaskExit, TaskIO, TaskStart,
};
use containerd_shim::protos::protobuf::well_known_types::timestamp::Timestamp;
use containerd_shim::protos::protobuf::{MessageDyn, MessageField};
use containerd_shim::protos::topics;
use containerd_shim::protos::ttrpc::{Code, context};
use containerd_shim::protos::types::task::ProcessInfo;
use containerd_shim::publisher::RemotePublisher;
use containerd_shim::{Config, ExitSignal, Flags, StartOpts, Task, TtrpcContext, TtrpcResult};
use litebox_guest_service_protocol::guest_service::{
    CreateContainerRequest, ExecProcessRequest as GuestExecRequest, Process as GuestProcess,
    ReleaseProcessRequest, RemoveContainerRequest, SignalProcessRequest, StartContainerRequest,
    TtyWinResizeRequest, WaitProcessRequest,
};
use litebox_guest_service_protocol::guest_service_ttrpc::GuestServiceClient;
use litebox_guest_service_protocol::{ContainerId, IMAGES, container_root};
use oci_spec::runtime::Spec;

use crate::Backend;
use crate::hooks::Hooks;
use crate::rootfs::{RootFs, WritableBinds};
#[cfg(unix)]
use crate::sandbox::RootMount;
use crate::sandbox::{Broker, BrokerNetwork, Images, StateDir, Volumes, remove_leftovers};
use crate::spec::{Bind, NetworkMode};
use crate::stdio::{GuestId, Host, Logger, Pumps};
use crate::{Result, error, internal, invalid, spec, unsupported};

/// How long an exit waits for the process's output to reach its host ends, which a child that
/// holds it can delay; how long the output may then stay without data, or last after an exec's
/// `Delete`, before the process is released; and how long the init's exit waits for the exec
/// processes' exits.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the guest service may take to answer a call made under the shim's locks, which it
/// must answer within it: one that does not is taken for dead.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
/// As [`CONTROL_TIMEOUT`], for a pod's application container's `CreateContainer`, which unpacks its
/// image.
const IMAGE_TIMEOUT: Duration = Duration::from_mins(10);
/// containerd's status for an unknown exit.
const UNKNOWN_STATUS: u32 = 255;
const KILLED_STATUS: u32 = 128 + 9;
/// `SIGSTOP` as the guest numbers signals (Linux's), whatever the host's number.
const STOP_SIGNAL: u32 = 19;
/// `<shim> CLEANER_MODE <namespace> <id> <bundle>` runs the `delete` action's cleaner.
const CLEANER_MODE: &str = "__litebox-cleaner";
/// How long the `delete` action waits for its cleaner: containerd kills the action after 5 s
/// (`io.containerd.timeout.shim.cleanup`).
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(4);

fn timestamp(at: SystemTime) -> MessageField<Timestamp> {
    let since_epoch = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    MessageField::some(Timestamp {
        seconds: i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
        nanos: i32::try_from(since_epoch.subsec_nanos()).unwrap_or_default(),
        ..Default::default()
    })
}

fn precondition(message: &str) -> crate::ttrpc::Error {
    error(Code::FAILED_PRECONDITION, message)
}

/// The guest service's failure while doing `what`, with its status's code and message (truncated,
/// so that the answer stays within ttrpc's limit).
fn guest_error(what: &str) -> impl FnOnce(crate::ttrpc::Error) -> crate::ttrpc::Error + '_ {
    move |failure| match failure {
        crate::ttrpc::Error::RpcStatus(status) => {
            let message = crate::truncated(&status.message).escape_debug();
            error(status.code(), format!("{what}: {message}"))
        }
        failure => internal(format!("{what}: {failure}")),
    }
}

/// A deadline of `timeout`.
fn deadline(timeout: Duration) -> context::Context {
    context::with_timeout(i64::try_from(timeout.as_nanos()).unwrap_or(i64::MAX))
}

/// Whether the guest service answered with `failure`, and so did not carry the call out. Its
/// `DEADLINE_EXCEEDED` is no answer: the call may still take effect.
fn answered(failure: &crate::ttrpc::Error) -> bool {
    matches!(
        failure,
        crate::ttrpc::Error::RpcStatus(status) if status.code() != Code::DEADLINE_EXCEEDED
    )
}

/// Stops `broker` if `result` failed without the guest service's answer (a timeout, or a failed
/// connection): its processes then exit through their watchers.
fn stop_unless_answered<T>(broker: &Broker, result: Result<T>) -> Result<T> {
    if let Err(failure) = &result
        && !answered(failure)
    {
        log::error!(
            "a call failed without the guest service's answer: {failure}; stopping the broker"
        );
        broker.stop();
    }
    result
}

/// Sets `HOME` from the guest's `/etc/passwd` unless `process` sets it, as runc does.
fn set_home(process: &mut GuestProcess, passwd: &[u8], uid: u32) {
    if !process.env.iter().any(|entry| entry.starts_with("HOME=")) {
        process
            .env
            .push(format!("HOME={}", crate::rootfs::home(passwd, uid)));
    }
}

/// The CRI pod whose daemon and broker run `spec`'s container, if any: on Windows, not one with
/// directory binds, which a pod's application container cannot have there yet (see
/// `Inner::create_later`), and which runs alone.
fn pod(spec: &Spec) -> Option<&str> {
    let pod = spec::sandbox_id(spec).filter(|pod| ContainerId::new(pod).is_some())?;
    #[cfg(windows)]
    {
        let binds = spec::plan(spec).ok()?.binds;
        if (binds.iter()).any(|bind| crate::rootfs::is_directory(&bind.source)) {
            return None;
        }
    }
    Some(pod)
}

/// Runs the `delete` action's cleaner, and exits, if this executable's `args` ask for it.
pub fn run_private_mode(args: &[OsString]) {
    let [_, mode, namespace, id, bundle] = args else {
        return;
    };
    if mode != CLEANER_MODE {
        return;
    }
    let deleted = match (namespace.to_str(), id.to_str(), bundle.to_str()) {
        (Some(namespace), Some(id), Some(bundle)) => delete(namespace, id, bundle),
        _ => Err(format!("invalid arguments {args:?}")),
    };
    if let Err(error) = &deleted {
        crate::report(error);
    }
    std::process::exit(i32::from(deleted.is_err()));
}

/// Runs [`delete`] in a cleaner, a copy of the shim that may outlive the action, and relays its
/// result if it ends within [`CLEANUP_TIMEOUT`]. containerd runs the action once, and kills it
/// past its own timeout, which stopping a container or running hooks may outlast. Past ours, the
/// action fails, so that containerd keeps the bundle, and the cleaner goes on alone.
fn delete_by_cleaner(namespace: &str, id: &str, bundle: &str) -> std::result::Result<(), String> {
    let failed = |error: std::io::Error| format!("cannot run the cleanup: {error}");
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    let mut command = Command::new(std::env::current_exe().map_err(failed)?);
    command
        .args([CLEANER_MODE, namespace, id, bundle])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut cleaner = crate::spawn_detached(&mut command).map_err(failed)?;
    let mut stderr = cleaner.stderr.take().expect("piped");
    let (relayed, relaying) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut stderr, &mut std::io::stderr());
        let _ = relayed.send(());
    });
    let ended = crate::exits_within(&cleaner, CLEANUP_TIMEOUT)
        .map_err(|error| format!("cannot wait for the cleanup: {error}"))?;
    if !ended {
        return Err(format!("the cleanup goes on in process {}", cleaner.id()));
    }
    let status = cleaner.wait().map_err(failed)?;
    // The hooks' children may keep its stderr open.
    let _ = relaying.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    if status.success() {
        Ok(())
    } else {
        Err(format!("the cleanup failed: {status}"))
    }
}

/// As runc's shim and `delete --force`, removes what a dead daemon left (see `remove_leftovers`)
/// and runs the `poststop` hooks of a container whose `Create` began, after removing its state. A
/// live daemon's locked state is left to its own cleanup.
fn delete(namespace: &str, id: &str, bundle: &str) -> std::result::Result<(), String> {
    let container_id =
        ContainerId::new(id).ok_or_else(|| format!("invalid container ID {id:?}"))?;
    let mut state_dir = StateDir::new(namespace, container_id);
    let dead = state_dir.try_lock();
    // Read first: should this outlast the action, the next action finds the state locked, and
    // containerd then removes the bundle.
    let spec = dead.then(|| spec::load(Path::new(bundle).join("config.json")));
    remove_leftovers(&state_dir, Path::new(bundle))?;
    if let Some(spec) = spec {
        // Keep the application's state and bundle as the retry path to a deleted sandbox.
        if let Ok(spec) = &spec
            && let Some(pod) = spec::sandbox_id(spec)
                .filter(|pod| *pod != id)
                .and_then(ContainerId::new)
        {
            let mut sandbox = StateDir::new(namespace, pod);
            if sandbox.try_lock() && sandbox.sandbox_deleted() {
                remove_leftovers(&sandbox, Path::new(bundle))?;
                sandbox.remove();
                sandbox.remove_daemon_dir();
            }
        }
        state_dir.remove();
        state_dir.remove_daemon_dir();
        match spec {
            Ok(spec) => {
                Hooks::new(&spec, id, bundle, 0).poststop(|error| crate::report(error));
            }
            Err(error) => crate::report(format!(
                "cannot run the poststop hooks: {:?}",
                error.to_string()
            )),
        }
    }
    Ok(())
}

pub struct Shim {
    backend: Backend,
    exit: Arc<ExitSignal>,
    namespace: String,
    id: String,
    bundle: String,
    socket: String,
    /// Set once the daemon has a working directory of its own (see `StateDir::create_daemon_dir`),
    /// which it removes as it drops, after the crate read its `address`.
    own_directory: OnceLock<()>,
    /// containerd's umask, while the daemon's socket is bound with its own.
    #[cfg(unix)]
    umask: OnceLock<rustix::fs::Mode>,
    #[cfg(windows)]
    debug: bool,
}

impl containerd_shim::Shim for Shim {
    type T = Service;

    fn new(runtime_id: &str, args: &Flags, _config: &mut Config) -> Self {
        // The crate only logs these signals. Restore termination before it can block opening
        // the log FIFO. Draining the server could hang on a pending Wait; the guardian takes
        // care of the broker when the daemon dies.
        #[cfg(target_os = "linux")]
        if args.action.is_empty() {
            for signal in [libc::SIGTERM, libc::SIGINT] {
                let always = Arc::new(AtomicBool::new(true));
                signal_hook::flag::register_conditional_default(signal, always)
                    .expect("cannot restore the default termination action");
            }
        }
        Self {
            backend: Backend::from_runtime(runtime_id)
                .expect("`main` runs the shim with a backend's runtime"),
            exit: Arc::default(),
            namespace: args.namespace.clone(),
            id: args.id.clone(),
            bundle: args.bundle.clone(),
            socket: args.socket.clone(),
            own_directory: OnceLock::new(),
            #[cfg(unix)]
            umask: OnceLock::new(),
            #[cfg(windows)]
            debug: args.debug,
        }
    }

    /// A CRI pod's containers share one daemon, as runc's shim's do, and its broker.
    fn start_shim(&mut self, opts: StartOpts) -> containerd_shim::Result<String> {
        // The bundle is the working directory.
        let spec = spec::load("config.json").ok();
        let grouping = spec.as_ref().and_then(pod).unwrap_or(&opts.id).to_owned();
        let (_, address) = containerd_shim::spawn(opts, &grouping, Vec::new())?;
        containerd_shim::util::write_address(&address)?;
        Ok(address)
    }

    /// containerd's cleanup after the daemon's death, whose guardian then killed the broker, and
    /// after any daemon's exit: see [`delete_by_cleaner`]. A failure fails the action, so that
    /// containerd keeps the bundle and retries once it reloads.
    fn delete_shim(&mut self) -> containerd_shim::Result<DeleteResponse> {
        delete_by_cleaner(&self.namespace, &self.id, &self.bundle)
            .map_err(containerd_shim::Error::Other)?;
        Ok(DeleteResponse {
            exit_status: KILLED_STATUS,
            exited_at: timestamp(SystemTime::now()),
            ..Default::default()
        })
    }

    fn wait(&mut self) {
        #[cfg(unix)]
        if let Some(&umask) = self.umask.get() {
            rustix::process::umask(umask);
        }
        self.exit.wait();
    }

    fn create_task_service(&self, publisher: RemotePublisher) -> Service {
        #[cfg(windows)]
        if let Err(error) = crate::sandbox::init_log(&self.namespace, &self.id, self.debug) {
            eprintln!("{}: cannot serve the log: {error}", self.backend.runtime());
            std::process::exit(1);
        }
        // The crate binds the daemon's socket next: the daemon's user's only, until `wait`.
        #[cfg(unix)]
        {
            let owner_only = rustix::fs::Mode::from_raw_mode(0o077);
            let _ = self.umask.set(rustix::process::umask(owner_only));
        }
        let state_dir = ContainerId::new(&self.id).map(|id| StateDir::new(&self.namespace, id));
        match state_dir.map(|state_dir| state_dir.create_daemon_dir(&self.socket)) {
            Some(Ok(directory)) => {
                let _ = self.own_directory.set(());
                if let Err(error) = std::env::set_current_dir(&directory) {
                    log::warn!("cannot enter the daemon's directory: {error}");
                }
            }
            Some(Err(error)) => log::warn!("cannot create the daemon's directory: {error}"),
            None => {}
        }
        let (events, outgoing) = mpsc::channel();
        let namespace = self.namespace.clone();
        std::thread::spawn(move || publish_events(publisher, &namespace, &outgoing));
        Service(Arc::new(Inner {
            backend: self.backend,
            lifecycle: Mutex::default(),
            processes: Mutex::default(),
            state: Mutex::default(),
            changed: Condvar::new(),
            events,
            exit: Arc::clone(&self.exit),
            namespace: self.namespace.clone(),
        }))
    }
}

impl Drop for Shim {
    fn drop(&mut self) {
        if self.own_directory.get().is_some()
            && let Some(id) = ContainerId::new(&self.id)
        {
            let state_dir = StateDir::new(&self.namespace, id);
            state_dir.leave_daemon_dir();
            state_dir.remove_daemon_dir();
        }
    }
}

enum Outgoing {
    Event(&'static str, Box<dyn MessageDyn>),
    /// Acknowledged once the events before it left.
    Flush(mpsc::SyncSender<()>),
}

// RemotePublisher owns the initial connection and cannot take a preconnected socket.
enum Publisher {
    Remote(RemotePublisher),
    #[cfg(unix)]
    Reconnected(containerd_shim::protos::EventsClient),
}

#[cfg(unix)]
fn event_socket(address: &str) -> rustix::io::Result<std::os::fd::OwnedFd> {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

    // A full accept queue must not stall the event queue. The RPC deadline only
    // applies after connect, and ttrpc expects a blocking socket once connected.
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    rustix::net::connect(&socket, &SocketAddrUnix::new(address)?)?;
    rustix::io::ioctl_fionbio(&socket, false)?;
    Ok(socket)
}

impl Publisher {
    fn reconnect() -> containerd_shim::Result<Self> {
        let address = std::env::var("TTRPC_ADDRESS")?;
        #[cfg(windows)]
        return RemotePublisher::new(address).map(Self::Remote);
        #[cfg(unix)]
        {
            use containerd_shim::protos::EventsClient;

            let socket = event_socket(&address).map_err(|err| containerd_shim::Error::IoError {
                context: "connecting to containerd".into(),
                err: err.into(),
            })?;
            let client = crate::sandbox::client(socket.into())?;
            Ok(Self::Reconnected(EventsClient::new(client)))
        }
    }

    fn publish(
        &self,
        topic: &str,
        namespace: &str,
        event: Box<dyn MessageDyn>,
    ) -> containerd_shim::Result<()> {
        let timeout = deadline(Duration::from_secs(5));
        match self {
            Self::Remote(publisher) => publisher.publish(timeout, topic, namespace, event),
            #[cfg(unix)]
            Self::Reconnected(client) => {
                use containerd_shim::protos::shim::events::ForwardRequest;

                let mut request = ForwardRequest::new();
                let envelope = request.mut_envelope();
                envelope.set_topic(topic.to_owned());
                envelope.set_namespace(namespace.to_owned());
                envelope.set_timestamp(containerd_shim::util::timestamp()?);
                envelope.set_event(containerd_shim::util::convert_to_any(event)?);
                client.forward(timeout, &request)?;
                Ok(())
            }
        }
    }
}

/// Publishes the events in order, each with a short retry.
fn publish_events(
    publisher: RemotePublisher,
    namespace: &str,
    outgoing: &mpsc::Receiver<Outgoing>,
) {
    let mut publisher = Some(Publisher::Remote(publisher));
    for message in outgoing {
        let (topic, event) = match message {
            Outgoing::Event(topic, event) => (topic, event),
            Outgoing::Flush(done) => {
                let _ = done.send(());
                continue;
            }
        };
        let mut publish = || -> containerd_shim::Result<()> {
            // Release a failed connection before the next attempt needs its descriptors.
            let connection = match publisher.take() {
                Some(connection) => connection,
                None => Publisher::reconnect()?,
            };
            connection.publish(topic, namespace, event.clone_box())?;
            publisher = Some(connection);
            Ok(())
        };
        for attempt in 1..=3 {
            if attempt > 1 {
                std::thread::sleep(Duration::from_secs(1));
            }
            match publish() {
                Ok(()) => break,
                Err(error) => log::warn!("cannot publish {topic} (attempt {attempt}): {error}"),
            }
        }
    }
}

pub struct Service(Arc<Inner>);

struct Inner {
    backend: Backend,
    /// Serializes container creation, start, deletion and shutdown, including hooks.
    /// A hook that starts, deletes or shuts down its own task waits for itself, as with runc.
    // TODO: allow other containers to start and be deleted during an image unpack.
    lifecycle: Mutex<()>,
    /// Serializes process start, deletion and release. Create doesn't need it: exec probes
    /// in running containers must proceed while another image unpacks. Lock order when
    /// combined: lifecycle, processes, state.
    processes: Mutex<()>,
    /// Held only briefly: never across a hook, a logging program's readiness or its reaping, so
    /// that they can call the shim.
    state: Mutex<State>,
    /// Notified when a process stops or is deleted.
    changed: Condvar,
    events: mpsc::Sender<Outgoing>,
    exit: Arc<ExitSignal>,
    namespace: String,
}

#[derive(Default)]
struct State {
    /// The broker of the first container, a pod's sandbox, until the last container's `Delete`.
    sandbox: Option<Sandbox>,
    containers: HashMap<String, Container>,
}

struct Sandbox {
    /// The first container's, a pod's sandbox if it serves `images`.
    id: String,
    broker: Arc<Broker>,
    state_dir: StateDir,
    client: Arc<GuestServiceClient>,
    /// A pod's, its application containers' roots.
    images: Option<Arc<Images>>,
    /// A pod's, its application containers' directory binds.
    volumes: Option<Arc<Volumes>>,
    /// Its spec's, which its application containers share.
    network: spec::Network,
    network_mode: NetworkMode,
}

struct Container {
    id: String,
    bundle: String,
    /// A pod's application container's, which only marks it for the `delete` action's cleanup: the
    /// sandbox's is the pod's.
    state_dir: Option<StateDir>,
    /// A pod's application container's, which holds its directory binds.
    volumes: Option<Arc<Volumes>>,
    broker: Arc<Broker>,
    hooks: Arc<Hooks>,
    client: Arc<GuestServiceClient>,
    /// The guest's `/etc/passwd`, for `HOME`.
    passwd: Vec<u8>,
    processes: HashMap<String, Process>,
    /// The last ID given to an exec process in the guest service.
    last_guest_id: u64,
}

struct Process {
    guest: GuestId,
    io: TaskIO,
    /// What an exec process runs, until it starts.
    spec: Option<GuestProcess>,
    started: bool,
    /// What a `Wait` that found the process holds on to.
    exit: Arc<OnceLock<Exit>>,
    /// Set by `CloseIO`.
    closing: Arc<AtomicBool>,
    /// Set by an exec process's `Delete`, which ends its watcher's wait for its output and its
    /// output's blocked writes to the host ends.
    deleted: Arc<AtomicBool>,
    /// The streams' threads, until the exit's watcher takes them.
    pumps: Option<Pumps>,
    /// Its `binary://` logging program, reaped when it is deleted.
    logger: Option<Logger>,
}

#[derive(Clone, Copy)]
struct Exit {
    status: u32,
    at: SystemTime,
}

impl Container {
    fn process(&mut self, exec_id: &str) -> Result<&mut Process> {
        self.processes
            .get_mut(exec_id)
            .ok_or_else(|| error(Code::NOT_FOUND, format!("process {exec_id:?} not found")))
    }
}

fn container<'a>(state: &'a mut State, id: &str) -> Result<&'a mut Container> {
    (state.containers.get_mut(id))
        .ok_or_else(|| error(Code::NOT_FOUND, format!("container {id} not found")))
}

/// The root file system of `request`'s container, from its root mounts or `plan`'s root, with
/// `plan`'s process updated to it; and what `write` makes of it while the mounts last. Its DNS is
/// `network`'s, else `plan`'s network's.
fn build_root<T>(
    request: &CreateTaskRequest,
    plan: &mut spec::Plan,
    guest_service: &Path,
    network: Option<&spec::Network>,
    network_mode: NetworkMode,
    writable: WritableBinds,
    write: impl FnOnce(&RootFs) -> Result<T>,
) -> Result<(RootFs, T)> {
    let bundle = Path::new(&request.bundle);
    // On Windows, the mounts are the container's layers, not the guest's root.
    #[cfg(unix)]
    let mounted = (!request.rootfs.is_empty())
        .then(|| RootMount::new(bundle, &request.rootfs))
        .transpose()?;
    #[cfg(unix)]
    let image = mounted
        .as_ref()
        .map_or_else(|| bundle.join(&plan.root), |root| root.path().to_owned());
    #[cfg(windows)]
    let image = bundle.join(&plan.root);
    let fs = RootFs::build(
        &image,
        guest_service,
        &plan.binds,
        &plan.process.cwd,
        network.unwrap_or(&plan.network),
        network_mode,
        writable,
    )?;
    // The working directory as runc resolves it in the image.
    plan.process.cwd.clone_from(&fs.cwd);
    set_home(&mut plan.process, &fs.passwd, plan.uid);
    let written = write(&fs)?;
    #[cfg(unix)]
    drop(mounted);
    Ok((fs, written))
}

/// What a pod's application containers share of its sandbox's.
struct Pod {
    images: Arc<Images>,
    volumes: Option<Arc<Volumes>>,
    broker: Arc<Broker>,
    client: Arc<GuestServiceClient>,
    network: spec::Network,
    network_mode: NetworkMode,
}

/// A created container's, for its [`Container`].
struct Created {
    host: Host,
    state_dir: Option<StateDir>,
    volumes: Option<Arc<Volumes>>,
    broker: Arc<Broker>,
    client: Arc<GuestServiceClient>,
    hooks: Hooks,
    /// The guest's `/etc/passwd`, for `HOME`.
    passwd: Vec<u8>,
}

fn task_io(stdin: &str, stdout: &str, stderr: &str, terminal: bool) -> TaskIO {
    TaskIO {
        stdin: stdin.to_owned(),
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
        terminal,
        ..Default::default()
    }
}

impl Process {
    fn new(guest: GuestId, io: TaskIO, spec: Option<GuestProcess>) -> Self {
        Self {
            guest,
            io,
            spec,
            started: false,
            exit: Arc::default(),
            closing: Arc::default(),
            deleted: Arc::default(),
            pumps: None,
            logger: None,
        }
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("the state's lock is poisoned")
    }

    fn lock_lifecycle(&self) -> MutexGuard<'_, ()> {
        self.lifecycle
            .lock()
            .expect("the lifecycle's lock is poisoned")
    }

    fn lock_processes(&self) -> MutexGuard<'_, ()> {
        self.processes.lock().expect("the process lock is poisoned")
    }

    fn publish(&self, topic: &'static str, event: Box<dyn MessageDyn>) {
        if self.events.send(Outgoing::Event(topic, event)).is_err() {
            log::error!("cannot publish {topic}: the publisher stopped");
        }
    }

    /// Stops the process `exec_id` of `container` with `status`, publishing its exit if `publish`.
    fn stop(&self, container: &mut Container, exec_id: &str, status: u32, publish: bool) {
        let (id, pid) = (container.id.clone(), container.broker.pid());
        let Some(process) = container.processes.get_mut(exec_id) else {
            return;
        };
        let at = SystemTime::now();
        if process.exit.set(Exit { status, at }).is_err() {
            return;
        }
        if let Some(pumps) = &process.pumps {
            pumps.stop();
        }
        if publish {
            let event = TaskExit {
                id: if exec_id.is_empty() {
                    id.clone()
                } else {
                    exec_id.to_owned()
                },
                container_id: id,
                pid,
                exit_status: status,
                exited_at: timestamp(at),
                ..Default::default()
            };
            self.publish(topics::TASK_EXIT_EVENT_TOPIC, Box::new(event));
        }
        self.changed.notify_all();
    }

    fn create(self: &Arc<Self>, request: &CreateTaskRequest) -> Result<CreateTaskResponse> {
        // Before it names any of the host's directories.
        let id = ContainerId::new(&request.id)
            .ok_or_else(|| invalid(format!("invalid container ID {:?}", request.id)))?;
        let _lifecycle = self.lock_lifecycle();
        if self.lock().containers.contains_key(&request.id) {
            return Err(error(Code::ALREADY_EXISTS, "the container exists"));
        }
        if !request.checkpoint.is_empty() || !request.parent_checkpoint.is_empty() {
            return Err(unsupported("checkpoints are not supported"));
        }
        let bundle = Path::new(&request.bundle);
        let spec = spec::load(bundle.join("config.json"))
            .map_err(|failure| invalid(format!("invalid config.json: {failure}")))?;
        let plan = spec::plan(&spec)?;
        // containerd's `windows` snapshotter gives the layers as mounts rather than in the spec.
        #[cfg(windows)]
        let plan = {
            let mut plan = plan;
            if !request.rootfs.is_empty() {
                plan.layers = crate::sandbox::layer_folders(&request.rootfs)?;
            }
            plan
        };
        if plan.process.terminal != request.terminal {
            return Err(invalid("the request and the spec disagree on the terminal"));
        }
        let io = task_io(
            &request.stdin,
            &request.stdout,
            &request.stderr,
            request.terminal,
        );
        let host = Host::open(&io, &request.id, &self.namespace)?;
        // An application container only of this pod.
        let sandbox = (self.lock().sandbox.as_ref()).map(|sandbox| {
            let images = (sandbox.images.clone())
                .filter(|_| spec::sandbox_id(&spec) == Some(sandbox.id.as_str()));
            images.map(|images| Pod {
                images,
                volumes: sandbox.volumes.clone(),
                broker: Arc::clone(&sandbox.broker),
                client: Arc::clone(&sandbox.client),
                network: sandbox.network.clone(),
                network_mode: sandbox.network_mode,
            })
        });
        let Created {
            host,
            state_dir,
            volumes,
            broker,
            client,
            hooks,
            passwd,
        } = match sandbox {
            None => self.create_first(request, id, &spec, plan, host),
            Some(Some(pod)) => self.create_later(request, id, &spec, plan, host, pod),
            Some(None) => {
                return Err(error(
                    Code::ALREADY_EXISTS,
                    "this shim serves another container, of no pod or another pod",
                ));
            }
        }?;
        let pid = broker.pid();
        // TODO: guest IDs of each creation's own, should a pod's container IDs be reused: CRI
        // never reuses one, but a recreated container's output could reach its deleted
        // namesake's copiers while they drain.
        let guest = GuestId {
            container_id: request.id.clone(),
            exec_id: String::new(),
        };
        let mut init = Process::new(guest, io.clone(), None);
        init.pumps = Some(Pumps::start(
            &client,
            &init.guest,
            host.ends,
            request.terminal,
            Arc::clone(&init.closing),
            Arc::clone(&init.deleted),
        ));
        init.logger = host.logger;
        let mut state = self.lock();
        let container = Container {
            id: request.id.clone(),
            bundle: request.bundle.clone(),
            state_dir,
            volumes,
            broker,
            hooks: Arc::new(hooks),
            client,
            passwd,
            processes: HashMap::from([(String::new(), init)]),
            last_guest_id: 0,
        };
        state.containers.insert(request.id.clone(), container);
        let event = TaskCreate {
            container_id: request.id.clone(),
            bundle: request.bundle.clone(),
            rootfs: request.rootfs.clone(),
            io: MessageField::some(io),
            pid,
            ..Default::default()
        };
        self.publish(topics::TASK_CREATE_EVENT_TOPIC, Box::new(event));
        drop(state);
        // The broker may have exited before the container was stored.
        self.broker_exited();
        Ok(CreateTaskResponse {
            pid,
            ..Default::default()
        })
    }

    /// Creates the first container, in a broker of its own, which serves a pod's images if it is
    /// the pod's sandbox.
    fn create_first(
        self: &Arc<Self>,
        request: &CreateTaskRequest,
        id: ContainerId<'_>,
        spec: &Spec,
        mut plan: spec::Plan,
        host: Host,
    ) -> Result<Created> {
        // Before the root archive, which can take long.
        let pod = spec::sandbox_id(spec) == Some(request.id.as_str());
        let broker_network = BrokerNetwork::open(self.backend, &plan.network, pod)?;
        let network_mode = broker_network.mode;
        if network_mode != NetworkMode::Isolated && !plan.publish.is_empty() {
            return Err(invalid(
                "the publish annotations (io.litebox.publish.*) are refused in a network \
                 namespace of the container's own, where guest sockets bind its ports directly",
            ));
        }
        if plan.interception.inbound.is_some()
            && (network_mode == NetworkMode::Isolated || cfg!(not(target_os = "linux")))
        {
            let requirement = match self.backend {
                Backend::Userland => "a network namespace of the container's own on Linux",
                #[cfg(target_os = "linux")]
                Backend::Vm(_) => "a CRI pod with its own network namespace joined by path",
            };
            return Err(unsupported(format!(
                "inbound interception (io.litebox.intercept.inbound) needs {requirement}"
            )));
        }
        #[cfg(target_os = "linux")]
        {
            plan.cgroup =
                spec::cgroup::plan(spec, self.backend, plan.resources.cpu_max.as_deref())?;
        }
        Broker::check(self.backend, &plan)?;
        let guest_service = crate::sandbox::guest_service();
        if !guest_service.is_file() {
            return Err(precondition(&format!(
                "the guest service {} does not exist: install a static litebox-guest-service next \
                 to the shim, or set LITEBOX_GUEST_SERVICE",
                guest_service.display()
            )));
        }
        let mut state_dir = StateDir::new(&self.namespace, id);
        state_dir.create(self.backend)?;
        let built = (|| {
            // The guest service makes it the container's root.
            let root = container_root(&request.id);
            // The broker's host files are path-based on Windows: a guest that renames entries could
            // make them follow a host link.
            #[cfg(windows)]
            let writable =
                WritableBinds::Refused("is not supported on Windows yet: bind it read-only");
            #[cfg(target_os = "linux")]
            let writable = WritableBinds::Taken(state_dir.broker_user());
            let (fs, archive) = build_root(
                request,
                &mut plan,
                &guest_service,
                None,
                network_mode,
                writable,
                |fs| fs.write_archive(&state_dir.archive(), &root),
            )?;
            let mut binds: Vec<Bind> = (fs.binds.iter())
                .map(|bind| Bind {
                    destination: format!("{root}{}", bind.destination),
                    ..bind.clone()
                })
                .collect();
            let images = pod.then(|| state_dir.create_images()).transpose()?;
            if images.is_some() {
                binds.push(Bind {
                    source: state_dir.images(),
                    destination: IMAGES.to_owned(),
                    read_only: true,
                });
            }
            let volumes = pod.then(|| state_dir.create_volumes(self.backend));
            let volumes = volumes.transpose()?.flatten();
            if let Some(volumes) = &volumes {
                binds.extend(volumes.binds());
            }
            let inner = Arc::clone(self);
            let exited = move || inner.broker_exited();
            let broker = Broker::spawn(
                self.backend,
                &state_dir,
                archive,
                &binds,
                &plan,
                broker_network,
                exited,
            )?;
            Ok::<_, crate::ttrpc::Error>((fs, images, volumes, broker))
        })();
        let (fs, images, volumes, broker) = built.inspect_err(|_| {
            state_dir.abort_create();
        })?;
        let network = plan.network.clone();
        // Once the broker runs, so that the hooks' state has its pid.
        let hooks = Hooks::new(spec, &request.id, &request.bundle, broker.pid());
        let created = hooks.create().and_then(|()| broker.connect(&state_dir));
        let created = created.and_then(|client| {
            client
                .create_container(
                    deadline(CONTROL_TIMEOUT),
                    &CreateContainerRequest {
                        container_id: request.id.clone(),
                        hostname: spec.hostname().clone().unwrap_or_default(),
                        process: MessageField::some(plan.process),
                        ..Default::default()
                    },
                )
                .map_err(guest_error("cannot create the container"))?;
            Ok(client)
        });
        let client = match created {
            Ok(client) => Arc::new(client),
            Err(failure) => {
                broker.teardown(&state_dir);
                drop(host);
                if state_dir.abort_create() {
                    hooks.poststop(|error| log::warn!("{error}"));
                }
                return Err(failure);
            }
        };
        let broker = Arc::new(broker);
        self.lock().sandbox = Some(Sandbox {
            id: request.id.clone(),
            broker: Arc::clone(&broker),
            state_dir,
            client: Arc::clone(&client),
            images: images.map(Arc::new),
            volumes: volumes.map(Arc::new),
            network,
            network_mode,
        });
        Ok(Created {
            host,
            state_dir: None,
            volumes: None,
            broker,
            client,
            hooks,
            passwd: fs.passwd,
        })
    }

    /// Creates a pod's application container from its image, written to the pod's `images` while
    /// the guest service unpacks it.
    fn create_later(
        &self,
        request: &CreateTaskRequest,
        id: ContainerId<'_>,
        spec: &Spec,
        mut plan: spec::Plan,
        host: Host,
        Pod {
            images,
            volumes,
            broker,
            client,
            network,
            network_mode,
        }: Pod,
    ) -> Result<Created> {
        // Before any mount or hook, which the `delete` action cleans up after a dead daemon.
        let mut state_dir = StateDir::new(&self.namespace, id);
        state_dir.create(self.backend)?;
        let name = format!("{}.tar", request.id);
        let guest_service = crate::sandbox::guest_service();
        let write = |fs: &RootFs| {
            if let (Some(bind), None) = (fs.binds.first(), &volumes) {
                let why = if cfg!(windows) {
                    "is not supported in a pod's application container yet"
                } else {
                    "needs mount privilege in a pod's application container"
                };
                return Err(unsupported(format!(
                    "the directory bind at {} {why}",
                    bind.destination
                )));
            }
            let file = (images.create(&name))
                .map_err(|error| internal(format!("cannot create the image {name}: {error}")))?;
            fs.write_image(file, &name)
        };
        #[cfg(windows)]
        let writable = WritableBinds::Refused("is not supported on Windows yet");
        // Refused before the host changes where the volumes cannot be staged.
        #[cfg(target_os = "linux")]
        let writable = if volumes.is_some() {
            WritableBinds::Taken(state_dir.broker_user())
        } else {
            WritableBinds::Refused("needs mount privilege in a pod's application container")
        };
        // On the sandbox's network.
        let built = build_root(
            request,
            &mut plan,
            &guest_service,
            Some(&network),
            network_mode,
            writable,
            write,
        );
        let created = built.and_then(|(fs, _)| {
            // Parents first, as the guest service binds them.
            let mut binds: Vec<&Bind> = fs.binds.iter().collect();
            binds.sort_by(|a, b| a.destination.cmp(&b.destination));
            let volumes = volumes.filter(|_| !binds.is_empty());
            if let Some(volumes) = &volumes
                && let Err(failure) = volumes.stage(&request.id, &binds)
            {
                volumes.remove(&request.id);
                return Err(failure);
            }
            let hooks = Hooks::new(spec, &request.id, &request.bundle, broker.pid());
            let created = hooks.create().and_then(|()| {
                let request = CreateContainerRequest {
                    container_id: request.id.clone(),
                    process: MessageField::some(plan.process),
                    volumes: binds.iter().map(|bind| bind.destination.clone()).collect(),
                    ..Default::default()
                };
                // TODO: distinguish a slow unpack from a lost guest service at `IMAGE_TIMEOUT`.
                let created = client.create_container(deadline(IMAGE_TIMEOUT), &request);
                stop_unless_answered(&broker, created)
                    .map(drop)
                    .map_err(guest_error("cannot create the container"))
            });
            if let Err(failure) = created {
                drop(host);
                // As runc does when `create` fails.
                hooks.poststop(|error| log::warn!("{error}"));
                if let Some(volumes) = &volumes {
                    volumes.remove(&request.id);
                }
                return Err(failure);
            }
            Ok((host, hooks, fs.passwd, volumes))
        });
        // Unpacked by now, or never to be.
        if let Err(error) = images.remove(&name)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            log::warn!("cannot remove the image {name}: {error}");
        }
        let (host, hooks, passwd, volumes) = created.inspect_err(|_| state_dir.remove())?;
        Ok(Created {
            host,
            state_dir: Some(state_dir),
            volumes,
            broker,
            client,
            hooks,
            passwd,
        })
    }

    /// Once the broker exited, stops the processes that have not started, as a failed `Start`
    /// does.
    fn broker_exited(&self) {
        let mut state = self.lock();
        for container in state.containers.values_mut() {
            if !container.broker.wait(Duration::ZERO) {
                continue;
            }
            let created: Vec<String> = (container.processes.iter())
                .filter(|(_, process)| !process.started)
                .map(|(exec_id, _)| exec_id.clone())
                .collect();
            for exec_id in created {
                self.stop(container, &exec_id, UNKNOWN_STATUS, exec_id.is_empty());
            }
        }
    }

    fn start(self: &Arc<Self>, request: &StartRequest) -> Result<StartResponse> {
        let exec_id = request.exec_id.as_str();
        let _lifecycle = exec_id.is_empty().then(|| self.lock_lifecycle());
        let processes = self.lock_processes();
        let startable = |state: &mut State| {
            let container = container(state, &request.id)?;
            let init_running = container
                .process("")
                .is_ok_and(|init| init.started && init.exit.get().is_none());
            let process = container.process(exec_id)?;
            if process.started || process.exit.get().is_some() {
                return Err(precondition("the process is not created"));
            }
            if !exec_id.is_empty() && !init_running {
                return Err(precondition("the container is not running"));
            }
            Ok(process.io.clone())
        };
        let mut state = self.lock();
        let io = startable(&mut state)?;
        // An exec's host ends, opened without the state's lock: its logging program may call the
        // shim before it is ready. The process lock keeps the container and the process.
        let mut files = None;
        if !exec_id.is_empty() {
            drop(state);
            let host = Host::open(&io, &request.id, &self.namespace);
            state = self.lock();
            files = Some(host.and_then(|host| {
                // Reaped at its `Delete`, even if it does not start.
                container(&mut state, &request.id)?.process(exec_id)?.logger = host.logger;
                startable(&mut state)?;
                Ok(host.ends)
            }));
        }
        // Alone, it takes the broker with it if it cannot start; a pod's others go on.
        let alone = state.containers.len() == 1;
        let container = container(&mut state, &request.id)?;
        let (pid, client) = (container.broker.pid(), Arc::clone(&container.client));
        let hooks = Arc::clone(&container.hooks);
        // Borrowed apart from the broker, which stops if the guest service does not answer.
        container.process(exec_id)?;
        let broker = &container.broker;
        let process = container.processes.get_mut(exec_id).expect("found above");
        let guest = process.guest.clone();
        let started = match files {
            None => {
                let start = StartContainerRequest {
                    container_id: guest.container_id.clone(),
                    ..Default::default()
                };
                let started = client.start_container(deadline(CONTROL_TIMEOUT), &start);
                // A pod's other containers go on unless the guest service is lost.
                stop_unless_answered(broker, started)
                    .map(drop)
                    .map_err(guest_error("cannot start the container"))
            }
            Some(files) => files.and_then(|files| {
                let spec = process
                    .spec
                    .take()
                    .expect("a created exec process has a spec");
                let terminal = spec.terminal;
                let exec = GuestExecRequest {
                    container_id: guest.container_id.clone(),
                    exec_id: guest.exec_id.clone(),
                    process: MessageField::some(spec),
                    ..Default::default()
                };
                let execed = client.exec_process(deadline(CONTROL_TIMEOUT), &exec);
                stop_unless_answered(broker, execed)
                    .map_err(guest_error("cannot start the process"))?;
                let closing = Arc::clone(&process.closing);
                let deleted = Arc::clone(&process.deleted);
                process.pumps = Some(Pumps::start(
                    &client, &guest, files, terminal, closing, deleted,
                ));
                Ok(())
            }),
        };
        if let Err(failure) = started {
            // containerd would take `NOT_FOUND` for a missing process, not a missing program.
            let (failure, status) = match failure {
                crate::ttrpc::Error::RpcStatus(status) if status.code() == Code::NOT_FOUND => {
                    (invalid(status.message), 127)
                }
                failure => (failure, UNKNOWN_STATUS),
            };
            // As with runc, an init process that cannot start exits, and the container with it;
            // an exec process is just gone.
            if exec_id.is_empty() {
                if alone {
                    container.broker.stop();
                }
                self.stop(container, exec_id, status, true);
            } else {
                self.stop(container, exec_id, UNKNOWN_STATUS, false);
            }
            return Err(failure);
        }
        let process = container.process(exec_id)?;
        process.started = true;
        let pumps = process.pumps.take().expect("a started process has pumps");
        let deleted = Arc::clone(&process.deleted);
        let init = Arc::clone(&container.process("")?.exit);
        let (inner, watched) = (Arc::clone(self), exec_id.to_owned());
        std::thread::spawn(move || {
            inner.watch(&client, &init, &watched, guest, &pumps, &deleted);
        });
        let event: (_, Box<dyn MessageDyn>) = if exec_id.is_empty() {
            let event = TaskStart {
                container_id: request.id.clone(),
                pid,
                ..Default::default()
            };
            (topics::TASK_START_EVENT_TOPIC, Box::new(event))
        } else {
            let event = TaskExecStarted {
                container_id: request.id.clone(),
                exec_id: exec_id.to_owned(),
                pid,
                ..Default::default()
            };
            (topics::TASK_EXEC_STARTED_EVENT_TOPIC, Box::new(event))
        };
        self.publish(event.0, event.1);
        drop(state);
        drop(processes);
        if exec_id.is_empty() {
            hooks.poststart();
        }
        Ok(StartResponse {
            pid,
            ..Default::default()
        })
    }

    /// Waits for the exit of the process `exec_id`, `guest` in the guest service, and publishes
    /// it once its output reached its host ends, or after [`DRAIN_TIMEOUT`]; the init's comes
    /// last. Then waits for the output's copiers to end (see [`Pumps::finish`]), or for the
    /// process's `Delete` (`deleted`), releases the process in the guest service, which ends what
    /// is left of its output, and stops the input. If the guest service fails to answer, the
    /// broker stops: before the exit is published if it fails to report it; not if the release
    /// fails because the container was deleted.
    fn watch(
        &self,
        client: &Arc<GuestServiceClient>,
        init: &Arc<OnceLock<Exit>>,
        exec_id: &str,
        guest: GuestId,
        pumps: &Pumps,
        deleted: &AtomicBool,
    ) {
        let request = WaitProcessRequest {
            container_id: guest.container_id.clone(),
            exec_id: guest.exec_id.clone(),
            ..Default::default()
        };
        let exit = client.wait_process(context::Context::default(), &request);
        let status = exit.as_ref().map_or(UNKNOWN_STATUS, |exit| {
            u32::try_from(exit.status)
                .ok()
                .filter(|status| *status <= 255)
                .unwrap_or(UNKNOWN_STATUS)
        });
        if !pumps.drain(DRAIN_TIMEOUT) {
            log::warn!("the output of process {exec_id:?} did not end by its exit");
        }
        let id = guest.container_id.as_str();
        let mut state = self.lock();
        if let Err(error) = &exit {
            log::error!("cannot wait for process {exec_id:?}: {error:?}; stopping the broker");
            if let Some(container) = state.containers.get(id) {
                container.broker.stop();
            }
        }
        if exec_id.is_empty() {
            let running_execs = |state: &mut State| {
                state.containers.get(id).is_some_and(|container| {
                    container.processes.iter().any(|(id, process)| {
                        !id.is_empty() && process.started && process.exit.get().is_none()
                    })
                })
            };
            state = self
                .changed
                .wait_timeout_while(state, DRAIN_TIMEOUT, running_execs)
                .expect("not poisoned")
                .0;
        }
        if let Some(container) = state.containers.get_mut(id) {
            self.stop(container, exec_id, status, true);
        }
        drop(state);
        if exit.is_ok() {
            if !pumps.finish(DRAIN_TIMEOUT, deleted) {
                log::warn!("the output of process {exec_id:?} did not end; releasing the process");
            }
            // Only in the same container, its init's exit tells, which no `Delete` and `Create`
            // replaces meanwhile: a deleted container's processes went with it.
            let _processes = self.lock_processes();
            let ours = |state: &State| {
                (state.containers.get(id))
                    .and_then(|container| container.processes.get(""))
                    .is_some_and(|process| Arc::ptr_eq(&process.exit, init))
            };
            if ours(&self.lock()) {
                let release = ReleaseProcessRequest {
                    container_id: id.to_owned(),
                    exec_id: guest.exec_id,
                    ..Default::default()
                };
                let released = client.release_process(deadline(CONTROL_TIMEOUT), &release);
                if let (Err(error), Some(container)) = (released, self.lock().containers.get(id)) {
                    log::error!(
                        "cannot release process {exec_id:?}: {error:?}; stopping the broker"
                    );
                    container.broker.stop();
                }
            }
        }
        pumps.stop();
    }

    fn exec(&self, request: &ExecProcessRequest) -> Result<()> {
        let process: oci_spec::runtime::Process = serde_json::from_slice(&request.spec.value)
            .map_err(|failure| invalid(format!("invalid exec process spec: {failure}")))?;
        // The request's terminal decides, as with runc.
        let (mut guest, uid) = spec::process(&process, request.terminal)?;
        let mut state = self.lock();
        let container = container(&mut state, &request.id)?;
        // A broker that ends after this check stops the new process through `broker_exited`.
        if container.broker.wait(Duration::ZERO)
            || !container
                .process("")
                .is_ok_and(|init| init.started && init.exit.get().is_none())
        {
            return Err(precondition("the container is not running"));
        }
        if request.exec_id.is_empty() || container.processes.contains_key(&request.exec_id) {
            return Err(error(
                Code::ALREADY_EXISTS,
                format!("exec process {:?} exists", request.exec_id),
            ));
        }
        let io = task_io(
            &request.stdin,
            &request.stdout,
            &request.stderr,
            request.terminal,
        );
        container.last_guest_id += 1;
        set_home(&mut guest, &container.passwd, uid);
        let id = GuestId {
            container_id: container.id.clone(),
            exec_id: container.last_guest_id.to_string(),
        };
        let process = Process::new(id, io, Some(guest));
        container.processes.insert(request.exec_id.clone(), process);
        let event = TaskExecAdded {
            container_id: request.id.clone(),
            exec_id: request.exec_id.clone(),
            ..Default::default()
        };
        self.publish(topics::TASK_EXEC_ADDED_EVENT_TOPIC, Box::new(event));
        Ok(())
    }

    fn kill(&self, request: &KillRequest) -> Result<()> {
        // LiteBox ends a process on a stop signal, and `SIGSTOP` cannot be caught.
        // TODO: forward it once LiteBox can stop a process.
        if request.signal == STOP_SIGNAL {
            return Err(unsupported("stopping processes is not supported yet"));
        }
        let mut state = self.lock();
        let container = container(&mut state, &request.id)?;
        let process = container.process(&request.exec_id)?;
        if process.exit.get().is_some() {
            return Err(error(Code::NOT_FOUND, "process already finished"));
        }
        if !process.started {
            if !request.exec_id.is_empty() {
                return Err(precondition("the process has not started"));
            }
            // A created container ends when killed.
            if request.signal != 0 {
                self.stop(container, "", KILLED_STATUS, true);
            }
            return Ok(());
        }
        let signal = SignalProcessRequest {
            container_id: process.guest.container_id.clone(),
            exec_id: process.guest.exec_id.clone(),
            signal: request.signal,
            all: request.all && request.exec_id.is_empty(),
            ..Default::default()
        };
        let signaled = container
            .client
            .signal_process(deadline(CONTROL_TIMEOUT), &signal);
        stop_unless_answered(&container.broker, signaled)
            .map(drop)
            .map_err(guest_error("cannot signal the process"))
    }

    fn delete(&self, request: &DeleteRequest) -> Result<DeleteResponse> {
        let _lifecycle = request.exec_id.is_empty().then(|| self.lock_lifecycle());
        let processes = self.lock_processes();
        let mut state = self.lock();
        let others = state.containers.len() > 1;
        let container = container(&mut state, &request.id)?;
        let pid = container.broker.pid();
        let process = container.process(&request.exec_id)?;
        let response = |exit: Exit, pid| DeleteResponse {
            pid,
            exit_status: exit.status,
            exited_at: timestamp(exit.at),
            ..Default::default()
        };
        if !request.exec_id.is_empty() {
            let exit = match process.exit.get() {
                Some(exit) => *exit,
                None if !process.started => Exit {
                    status: 0,
                    at: SystemTime::now(),
                },
                None => return Err(precondition("the process is running")),
            };
            let pid = if process.started { pid } else { 0 };
            // Its output ends within `DRAIN_TIMEOUT` (see `watch`), even if a child still writes
            // to it, as runc's shim ends an exec's output at its `Delete`.
            process.deleted.store(true, Ordering::SeqCst);
            let process = container.processes.remove(&request.exec_id);
            self.changed.notify_all();
            drop(state);
            // Container deletion must not run poststop until this logger is reaped.
            drop(process);
            drop(processes);
            return Ok(response(exit, pid));
        }
        // Deleting a created container ends it.
        if !process.started {
            self.stop(container, "", KILLED_STATUS, true);
        }
        let Some(exit) = container.process("")?.exit.get().copied() else {
            return Err(precondition("the container is running"));
        };
        let sandbox = if others {
            let (client, broker) = (Arc::clone(&container.client), Arc::clone(&container.broker));
            // The pod may outlive its pause container and the pause container's bundle.
            if let Some(pod) = state.sandbox.as_ref().filter(|pod| pod.id == request.id)
                && let Some(images) = &pod.images
            {
                images
                    .mark_sandbox_deleted()
                    .map_err(|error| internal(format!("cannot mark the pod's state: {error}")))?;
            }
            drop(state);
            let remove = RemoveContainerRequest {
                container_id: request.id.clone(),
                ..Default::default()
            };
            let removed = client.remove_container(deadline(CONTROL_TIMEOUT), &remove);
            if let Err(failure) = stop_unless_answered(&broker, removed) {
                let gone = matches!(&failure, crate::ttrpc::Error::RpcStatus(status)
                    if status.code() == Code::NOT_FOUND);
                if answered(&failure) && !gone {
                    return Err(guest_error("cannot remove the container")(failure));
                }
                log::warn!("cannot remove the container: {failure:?}");
            }
            None
        } else {
            // The lifecycle lock excludes other users of the sandbox during teardown.
            let sandbox = state.sandbox.take();
            drop(state);
            if let Some(s) = &sandbox {
                s.broker.teardown(&s.state_dir);
                #[cfg(target_os = "linux")]
                if let Err(err) = s.state_dir.cleanup_cgroup() {
                    self.lock().sandbox = sandbox;
                    return Err(internal(format!("cannot remove cgroup: {err}")));
                }
            }
            sandbox
        };
        state = self.lock();
        let mut container = state
            .containers
            .remove(&request.id)
            .expect("kept by the lifecycle");
        drop(state);
        drop(processes);
        self.changed.notify_all();
        // The outputs of an init that never ran end with its broker, or its removal.
        if let Some(pumps) = container
            .processes
            .get("")
            .and_then(|init| init.pumps.as_ref())
            && !pumps.drain(DRAIN_TIMEOUT)
        {
            log::warn!("the output of the init process did not end in time");
        }
        // As an exec's `Delete` does, ends their output's blocked writes to the host ends, which the
        // broker, lasting for the pod's other containers, would otherwise keep.
        for process in container.processes.values() {
            process.deleted.store(true, Ordering::SeqCst);
        }
        // Reaps their logging programs.
        container.processes.clear();
        container.hooks.poststop(|error| log::warn!("{error}"));
        if let Some(volumes) = &container.volumes {
            volumes.remove(&container.id);
        }
        if let Some(state_dir) = container.state_dir.take() {
            state_dir.remove();
        }
        if let Some(sandbox) = sandbox {
            sandbox.state_dir.remove();
        }
        let event = TaskDelete {
            container_id: container.id,
            pid,
            exit_status: exit.status,
            exited_at: timestamp(exit.at),
            ..Default::default()
        };
        self.publish(topics::TASK_DELETE_EVENT_TOPIC, Box::new(event));
        Ok(response(exit, pid))
    }

    fn wait(&self, request: &WaitRequest) -> Result<WaitResponse> {
        let mut state = self.lock();
        let exit = Arc::clone(
            &container(&mut state, &request.id)?
                .process(&request.exec_id)?
                .exit,
        );
        loop {
            if let Some(exit) = exit.get() {
                return Ok(WaitResponse {
                    exit_status: exit.status,
                    exited_at: timestamp(exit.at),
                    ..Default::default()
                });
            }
            let deleted = (state.containers.get(&request.id))
                .and_then(|container| container.processes.get(&request.exec_id))
                .is_none_or(|process| !Arc::ptr_eq(&process.exit, &exit));
            if deleted {
                return Err(error(Code::NOT_FOUND, "the process was deleted"));
            }
            state = self
                .changed
                .wait(state)
                .expect("the state's lock is poisoned");
        }
    }

    fn state(&self, request: &StateRequest) -> Result<StateResponse> {
        let mut state = self.lock();
        let container = container(&mut state, &request.id)?;
        let (bundle, pid) = (container.bundle.clone(), container.broker.pid());
        let process = container.process(&request.exec_id)?;
        let exit = process.exit.get();
        let status = match (exit, process.started) {
            (Some(_), _) => Status::STOPPED,
            (None, true) => Status::RUNNING,
            (None, false) => Status::CREATED,
        };
        Ok(StateResponse {
            id: request.id.clone(),
            bundle,
            pid: if request.exec_id.is_empty() || process.started {
                pid
            } else {
                0
            },
            status: status.into(),
            stdin: process.io.stdin.clone(),
            stdout: process.io.stdout.clone(),
            stderr: process.io.stderr.clone(),
            terminal: process.io.terminal,
            exit_status: exit.map_or(0, |exit| exit.status),
            exited_at: exit.map_or_else(MessageField::none, |exit| timestamp(exit.at)),
            exec_id: request.exec_id.clone(),
            ..Default::default()
        })
    }

    fn resize_pty(&self, request: &ResizePtyRequest) -> Result<()> {
        let mut state = self.lock();
        let container = container(&mut state, &request.id)?;
        let process = container.process(&request.exec_id)?;
        if process.exit.get().is_some() {
            return Err(error(Code::NOT_FOUND, "the process exited"));
        }
        // As with runc, one without a terminal, or an exec process not started, has none to
        // resize; the init's terminal exists from its `Create`.
        if !process.io.terminal || (!process.started && !request.exec_id.is_empty()) {
            return Ok(());
        }
        let resize = TtyWinResizeRequest {
            container_id: process.guest.container_id.clone(),
            exec_id: process.guest.exec_id.clone(),
            row: request.height,
            column: request.width,
            ..Default::default()
        };
        let resized = container
            .client
            .tty_win_resize(deadline(CONTROL_TIMEOUT), &resize);
        stop_unless_answered(&container.broker, resized)
            .map(drop)
            .map_err(guest_error("cannot resize the terminal"))
    }
}

impl Task for Service {
    fn state(&self, _ctx: &TtrpcContext, request: StateRequest) -> TtrpcResult<StateResponse> {
        self.0.state(&request)
    }

    fn create(
        &self,
        _ctx: &TtrpcContext,
        request: CreateTaskRequest,
    ) -> TtrpcResult<CreateTaskResponse> {
        log::info!("create {}", request.id);
        self.0.create(&request)
    }

    fn start(&self, _ctx: &TtrpcContext, request: StartRequest) -> TtrpcResult<StartResponse> {
        log::info!("start {} {:?}", request.id, request.exec_id);
        self.0.start(&request)
    }

    fn delete(&self, _ctx: &TtrpcContext, request: DeleteRequest) -> TtrpcResult<DeleteResponse> {
        log::info!("delete {} {:?}", request.id, request.exec_id);
        self.0.delete(&request)
    }

    /// The init process's pid, the broker's, until it stopped.
    // TODO: also list the runners, the host processes of guest processes.
    fn pids(&self, _ctx: &TtrpcContext, request: PidsRequest) -> TtrpcResult<PidsResponse> {
        let mut state = self.0.lock();
        let container = container(&mut state, &request.id)?;
        let pid = container.broker.pid();
        let running = container.process("")?.exit.get().is_none();
        let processes = running.then(|| ProcessInfo {
            pid,
            ..Default::default()
        });
        Ok(PidsResponse {
            processes: processes.into_iter().collect(),
            ..Default::default()
        })
    }

    fn kill(&self, _ctx: &TtrpcContext, request: KillRequest) -> TtrpcResult<Empty> {
        log::info!(
            "kill {} {:?} {}",
            request.id,
            request.exec_id,
            request.signal
        );
        self.0.kill(&request).map(|()| Empty::new())
    }

    fn exec(&self, _ctx: &TtrpcContext, request: ExecProcessRequest) -> TtrpcResult<Empty> {
        log::info!("exec {} {:?}", request.id, request.exec_id);
        self.0.exec(&request).map(|()| Empty::new())
    }

    fn close_io(&self, _ctx: &TtrpcContext, request: CloseIORequest) -> TtrpcResult<Empty> {
        let mut state = self.0.lock();
        let process = container(&mut state, &request.id)?.process(&request.exec_id)?;
        if request.stdin {
            process.closing.store(true, Ordering::SeqCst);
        }
        Ok(Empty::new())
    }

    fn wait(&self, _ctx: &TtrpcContext, request: WaitRequest) -> TtrpcResult<WaitResponse> {
        self.0.wait(&request)
    }

    fn connect(
        &self,
        _ctx: &TtrpcContext,
        request: ConnectRequest,
    ) -> TtrpcResult<ConnectResponse> {
        let mut state = self.0.lock();
        let task_pid =
            container(&mut state, &request.id).map_or(0, |container| container.broker.pid());
        Ok(ConnectResponse {
            shim_pid: std::process::id(),
            task_pid,
            ..Default::default()
        })
    }

    fn shutdown(&self, _ctx: &TtrpcContext, _request: ShutdownRequest) -> TtrpcResult<Empty> {
        let _lifecycle = self.0.lock_lifecycle();
        if self.0.lock().containers.is_empty() {
            let (done, flushed) = mpsc::sync_channel(1);
            if self.0.events.send(Outgoing::Flush(done)).is_ok() {
                let _ = flushed.recv_timeout(Duration::from_secs(5));
            }
            self.0.exit.signal();
        }
        Ok(Empty::new())
    }

    fn resize_pty(&self, _ctx: &TtrpcContext, request: ResizePtyRequest) -> TtrpcResult<Empty> {
        self.0.resize_pty(&request).map(|()| Empty::new())
    }

    // The generated defaults answer `NOT_FOUND`, which containerd takes for a missing process.

    // TODO: pause and resume once LiteBox can stop a process.
    fn pause(&self, _ctx: &TtrpcContext, _request: PauseRequest) -> TtrpcResult<Empty> {
        Err(unsupported("pausing is not supported yet"))
    }

    fn resume(&self, _ctx: &TtrpcContext, _request: ResumeRequest) -> TtrpcResult<Empty> {
        Err(unsupported("resuming is not supported yet"))
    }

    fn checkpoint(
        &self,
        _ctx: &TtrpcContext,
        _request: CheckpointTaskRequest,
    ) -> TtrpcResult<Empty> {
        Err(unsupported("checkpoints are not supported"))
    }

    fn update(&self, _ctx: &TtrpcContext, request: UpdateTaskRequest) -> TtrpcResult<Empty> {
        container(&mut self.0.lock(), &request.id)?;
        Ok(Empty::new())
    }

    // TODO: report the broker's and its runners' CPU time and memory.
    fn stats(&self, _ctx: &TtrpcContext, _request: StatsRequest) -> TtrpcResult<StatsResponse> {
        Err(unsupported("statistics are not supported yet"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use containerd_shim::protos::ttrpc::{self, Code, TtrpcContext};
    use litebox_guest_service_protocol::guest_service::{Empty, ExecProcessRequest};
    use litebox_guest_service_protocol::guest_service_ttrpc::{
        GuestService, GuestServiceClient, create_guest_service,
    };

    use super::{answered, deadline, pod};
    use crate::error;

    #[cfg(unix)]
    #[test]
    fn a_full_accept_queue_does_not_block_event_reconnection() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // Linux admits one connection even with a zero backlog.
        rustix::net::listen(&listener, 0).unwrap();
        let _queued = UnixStream::connect(&path).unwrap();
        assert_eq!(
            super::event_socket(path.to_str().unwrap()).unwrap_err(),
            rustix::io::Errno::AGAIN
        );
    }

    struct TimingOut;

    impl GuestService for TimingOut {
        fn exec_process(&self, _: &TtrpcContext, _: ExecProcessRequest) -> ttrpc::Result<Empty> {
            Err(error(Code::DEADLINE_EXCEEDED, "timeout"))
        }
    }

    #[test]
    fn a_pod_s_containers_share_its_daemon_but_on_windows_those_with_directory_binds() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hosts");
        std::fs::write(&file, "").unwrap();
        let spec = |source: &std::path::Path| -> oci_spec::runtime::Spec {
            serde_json::from_value(serde_json::json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs"},
                "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
                "annotations": {"io.kubernetes.cri.sandbox-id": "pod"},
                "mounts": [{"destination": "/data", "type": "bind", "source": source}],
            }))
            .unwrap()
        };
        assert_eq!(pod(&spec(&file)), Some("pod"));
        let alone = if cfg!(windows) { None } else { Some("pod") };
        assert_eq!(pod(&spec(dir.path())), alone);
    }

    #[test]
    fn the_guest_service_s_deadline_exceeded_is_no_answer() {
        #[cfg(unix)]
        let (_dir, address) = {
            let dir = tempfile::tempdir().unwrap();
            let address = format!("unix://{}", dir.path().join("socket").display());
            (dir, address)
        };
        #[cfg(windows)]
        let address = format!(r"\\.\pipe\litebox-shim-service-test-{}", std::process::id());
        let mut server = ttrpc::Server::new()
            .bind(&address)
            .unwrap()
            .register_service(create_guest_service(Arc::new(TimingOut)));
        server.start().unwrap();
        // On Windows, the server creates its pipe once it runs.
        let deadline_at = std::time::Instant::now() + Duration::from_secs(5);
        let client = loop {
            match ttrpc::Client::connect(&address) {
                Err(_) if std::time::Instant::now() < deadline_at => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                client => break client.unwrap(),
            }
        };
        let client = GuestServiceClient::new(client);
        let request = ExecProcessRequest::new();
        let failure = client
            .exec_process(deadline(Duration::from_secs(5)), &request)
            .unwrap_err();
        assert!(
            matches!(&failure, ttrpc::Error::RpcStatus(status)
                if status.code() == Code::DEADLINE_EXCEEDED),
            "{failure:?}"
        );
        assert!(!answered(&failure));
        server.shutdown();
    }
}
