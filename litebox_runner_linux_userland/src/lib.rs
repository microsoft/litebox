// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use anyhow::{Context as _, Result, anyhow};
use clap::Parser;
use litebox::platform::{ForkError, ProcessHandle as _, ProcessProvider};
use litebox::process::ProcessError;
use litebox_platform_linux_userland::LinuxUserland as Platform;
use litebox_platform_linux_userland::SeccompScope;
use std::convert::Infallible;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;

use litebox_broker_local_userland as broker;
use litebox_broker_transport_linux_userland::existing_runner::ExistingRunnerDescriptor;
use litebox_common_linux::program_startup::{
    LinuxForkStartup, LinuxProcessStartup, LinuxProgramStartup, PendingSignalQueues,
};
use litebox_common_linux::signal::{SigSet, Signal};

// Use a stable non-root guest identity instead of mirroring the host user. This keeps shim
// credentials aligned with packaged guest files.
const DEFAULT_GUEST_UID: u32 = 1000;
const DEFAULT_GUEST_GID: u32 = 1000;
const MANAGED_PROXY_ENV_KEYS: [&str; 5] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "NO_PROXY",
];

/// Descriptor number of a native clone's broker control socket.
///
/// A runner's broker association occupies the lowest descriptors after the standard streams, as
/// the broker starts runners with nothing else open: the control socket, the shared-memory and
/// control-ring memfds, the shared-object socket, and the control socket's shutdown duplicate, in
/// that order. A clone that keeps only its standard streams and the control socket the broker
/// created for it, moved to this number, recreates that layout, which the inherited syscall
/// filter is bound to.
const NATIVE_FORK_STREAM_FD: RawFd = 3;
/// Shared-memory and control-ring descriptors of a native fork-capable runner.
const NATIVE_FORK_POSITIONAL_IO_FDS: [RawFd; 2] = [4, 5];
/// Shared-object socket of a native fork-capable runner.
const NATIVE_FORK_SHARED_OBJECT_FD: RawFd = 6;
/// Shutdown descriptor of a native fork-capable runner.
const NATIVE_FORK_SHUTDOWN_FD: RawFd = 7;
#[derive(Clone)]
struct NativeForkRunner {
    memory: Arc<litebox_shim_linux::MemoryManager<Platform>>,
    /// Receives the control sockets the broker creates for clones.
    platform: &'static Platform,
}

impl NativeForkRunner {
    /// Configures `builder` to start native fork children.
    fn install(
        builder: litebox_shim_linux::LinuxShimBuilder<Platform>,
        platform: &'static Platform,
    ) -> litebox_shim_linux::LinuxShimBuilder<Platform> {
        // SAFETY: `run_child` abandons the copied task, resets platform state,
        // and negotiates over its own socket before running the guest in a fresh shim.
        unsafe { builder.with_native_fork_runner(|memory| Self { memory, platform }) }
    }

    /// Bootstraps the clone on its rewound stack and runs the guest to its exit.
    ///
    /// # Safety
    ///
    /// As for [`ForkRunner::run_child`](litebox_shim_linux::syscalls::process::ForkRunner::run_child).
    unsafe fn continue_child(&self, control: OwnedFd) -> ! {
        // SAFETY: The clone contains only this thread, and this function never returns through
        // the copied guest task or its thread-registration guard.
        let status = match unsafe { Platform::prepare_fork_child() }
            .context("failed to prepare native fork child")
            .and_then(|()| self.bootstrap_child(control))
        {
            Ok(status) => status,
            Err(error) => {
                litebox_util_log::error!("native fork child bootstrap failed: {error:#}");
                127
            }
        };
        // Do not run destructors or atexit handlers copied from the multithreaded parent runtime.
        // SAFETY: `_exit` terminates this process immediately with a conventional shell status.
        unsafe { libc::_exit(status) }
    }

    /// Rebuilds the runtime in a clone and returns the guest's exit status.
    fn bootstrap_child(&self, control: OwnedFd) -> Result<i32> {
        // SAFETY: The clone has a single thread, and nothing uses the closed descriptors.
        unsafe {
            litebox_platform_linux_userland::process::close_descriptors_except(&[
                control.as_raw_fd()
            ])
        }
        .context("failed to close inherited descriptors")?;
        let control = litebox_platform_linux_userland::process::move_descriptor(
            control,
            NATIVE_FORK_STREAM_FD,
        )
        .context("failed to place the broker control socket")?;
        // SAFETY: clone copied only this thread, the inherited handlers remain installed, and
        // this path never returns through or destroys the copied parent runtime.
        let platform = unsafe { Platform::new_after_process_clone() };
        #[cfg(target_arch = "x86_64")]
        platform.set_guest_tls_mode(litebox_platform_linux_userland::GuestTlsMode::Linux);
        let control = std::os::unix::net::UnixStream::from(control);
        let (connection, startup) =
            litebox_platform_linux_userland::with_guest_signals_blocked(|| {
                // A broker that identifies senders only by process ID rejects data already queued
                // when it admits this clone, as it may predate the pin that keeps this clone's
                // process ID from naming another process. Others admit the clone at once.
                litebox_broker_transport_linux_userland::unix_socket::wait_for_broker_admission(
                    &control,
                )
                .context("the broker did not admit the native fork child")?;
                broker::connect_stream(control)
            })?;
        let broker::BrokerConnection {
            local,
            notifications,
            coordinator,
            positional_io_fds,
            shutdown_fd,
            shared_object_channel,
            process_image,
        } = connection;
        if positional_io_fds != NATIVE_FORK_POSITIONAL_IO_FDS
            || shutdown_fd != NATIVE_FORK_SHUTDOWN_FD
            || shared_object_channel.as_raw_fd() != NATIVE_FORK_SHARED_OBJECT_FD
        {
            anyhow::bail!("native fork child received broker descriptors at unexpected numbers");
        }
        if process_image.is_some() {
            anyhow::bail!("native fork child unexpectedly received a process image");
        }
        platform.set_shared_object_channel(shared_object_channel);
        let (litebox, process_id, initial_thread) =
            litebox::LiteBox::new_process_with_broker_local(platform, local);
        if let Some(reader) = litebox.broker_clock_reader() {
            platform.set_broker_clock_reader(reader);
        }
        let process_id =
            i32::try_from(process_id.0).context("process ID does not fit Linux pid_t")?;
        coordinator.install_dispatch(litebox.broker_failure_dispatcher());
        litebox_platform_linux_userland::with_guest_signals_blocked(|| {
            broker::start_notification_receiver(
                notifications,
                coordinator,
                litebox.broker_notification_dispatcher(),
            )
        })?;
        // SAFETY: Sibling guests were paused with memory-manager locks released before the
        // clone. The fresh platform supports the inherited mappings, and the old runtime is
        // abandoned.
        let builder = unsafe {
            litebox_shim_linux::LinuxShimBuilder::new_for_native_fork(
                platform,
                litebox,
                process_id,
                Arc::clone(&self.memory),
            )
        };
        let shim = Self::install(builder, platform).build();
        let startup = startup.context("native fork child has no startup data")?;
        // SAFETY: The startup describes this clone, whose inherited memory manager the fresh shim
        // now owns; this path never returns to the copied parent runtime.
        let program =
            unsafe { shim.restore_fork_from_native_clone(&startup.payload, initial_thread) }
                .context("failed to restore native fork state")?;
        Ok(run_program(&shim, program))
    }
}

impl litebox_shim_linux::syscalls::process::ForkRunner<Platform> for NativeForkRunner {
    /// The runner's end of the control socket the broker created for the clone.
    type ControlChannel = OwnedFd;

    fn create_control_channel(
        &self,
        child: &litebox::process::PendingChild,
    ) -> Result<OwnedFd, ForkError<ProcessError>> {
        let token = child.request_child_connection().map_err(|error| {
            litebox_util_log::error!("failed to connect native fork child: {error}");
            match error {
                // A broker that cannot create the connection requests copy-based startup.
                ProcessError::Unavailable => ForkError::Unsupported,
                error => ForkError::Failed(error),
            }
        })?;
        let control = self.platform.take_shared_object(token.0).map_err(|error| {
            litebox_util_log::error!("failed to receive native fork control socket: {error}");
            ForkError::Failed(ProcessError::ServiceFailed)
        })?;
        // The socket must stay clear of the descriptors the clone recreates.
        if control.as_raw_fd() <= NATIVE_FORK_SHUTDOWN_FD {
            litebox_util_log::warn!("native fork control socket overlaps broker descriptors");
            return Err(ForkError::Unsupported);
        }
        Ok(control)
    }

    fn encode_runner_descriptor(
        &self,
        process: &<Platform as ProcessProvider>::ProcessHandle,
        _control: &OwnedFd,
    ) -> Result<Vec<u8>, ProcessError> {
        let process_id = process.process_id().map_err(|error| {
            litebox_util_log::error!("failed to identify native fork child: {error}");
            ProcessError::ServiceFailed
        })?;
        ExistingRunnerDescriptor { process_id }
            .encode()
            .map_err(|_| ProcessError::OutOfMemory)
    }

    unsafe fn run_child(&self, control: OwnedFd) -> ! {
        // TODO: Free the parent runner's runtime (its shim, `LiteBox`, guest tasks, and broker
        // endpoint) and the stacks of its other threads. They stay in the clone, owned by the
        // frames the clone abandons and by threads the clone lacks, and every later generation of
        // a fork chain inherits them again, because guest `execve` keeps the runner process.
        // Dropping the runtime would send the parent's requests (e.g., closing its handles or
        // cancelling this pending child) on the clone's association, close the descriptors the
        // clone's own association reuses, and might wait on locks of threads the clone lacks.
        let runner = self.clone();
        let continue_child = move || -> Infallible {
            // SAFETY: `run_child`'s caller meets `continue_child`'s requirements.
            unsafe { runner.continue_child(control) }
        };
        // SAFETY: The clone contains only this thread, which abandons the copied frames, including
        // those below the depth at which it first entered the guest.
        unsafe { litebox_platform_linux_userland::process::rewind_stack_and_run(continue_child) }
    }
}

/// Runs a Linux program with LiteBox on unmodified Linux and returns its exit code.
///
/// Detailed logging can be controlled via the `LITEBOX_LOG` environment variable. For example:
/// - `LITEBOX_LOG=debug` to show debug and higher level logs
/// - `LITEBOX_LOG=litebox=debug,litebox::fs=trace` for multiple filters at different levels
#[derive(Parser, Debug)]
pub struct CliArgs {
    /// The program and arguments passed to it (e.g., `/usr/bin/python3 --version`).
    ///
    /// The program path must be absolute and refer to a file in the broker-owned file system.
    #[arg(trailing_var_arg = true, value_hint = clap::ValueHint::CommandWithArguments)]
    pub program_and_arguments: Vec<String>,
    /// Environment variables passed to the program (`K=V` pairs; can be invoked multiple times)
    #[arg(long = "env")]
    pub environment_variables: Vec<String>,
    /// Forward the existing environment variables
    #[arg(long = "forward-env")]
    pub forward_environment_variables: bool,
    /// The guest user ID the program runs as, both real and effective. User 0 is guest root, with
    /// the privileges LiteBox grants root, such as creating PID namespaces, and none on the host.
    /// Provisional until the guest credential model is designed.
    #[arg(
        long = "guest-uid",
        value_name = "UID",
        default_value_t = DEFAULT_GUEST_UID,
        value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX)),
        requires = "unstable",
        help_heading = "Unstable Options"
    )]
    pub guest_uid: u32,
    /// The guest group ID the program runs as, both real and effective. Provisional until the
    /// guest credential model is designed.
    #[arg(
        long = "guest-gid",
        value_name = "GID",
        default_value_t = DEFAULT_GUEST_GID,
        value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX)),
        requires = "unstable",
        help_heading = "Unstable Options"
    )]
    pub guest_gid: u32,
    /// Allow using unstable options
    #[arg(short = 'Z', long = "unstable")]
    pub unstable: bool,
    /// Broker-supplied Unix socket path for the local control channel.
    #[arg(
        long = "broker-control-channel",
        value_name = "PATH",
        value_hint = clap::ValueHint::FilePath,
        hide = true,
        requires = "unstable",
        help_heading = "Unstable Options"
    )]
    pub broker_control_channel: Option<PathBuf>,
    /// Broker-supplied proxy URL for managed HTTP and HTTPS egress.
    #[arg(
        long = "broker-proxy-url",
        value_name = "URL",
        hide = true,
        requires = "broker_control_channel",
        help_heading = "Unstable Options"
    )]
    pub broker_proxy_url: Option<String>,
}

/// Run Linux programs with LiteBox on unmodified Linux
///
/// # Panics
///
/// Can panic if any particulars of the environment are not set up as expected. Ideally, would not
/// panic. If it does actually panic, then ping the authors of LiteBox, and likely a better error
/// message could be thrown instead.
pub fn run(cli_args: CliArgs) -> Result<i32> {
    // Only out-of-process runners continue forked children. The shim's own setting decides, as it
    // may come from the shim's feature alone.
    #[cfg(target_arch = "aarch64")]
    if litebox_shim_linux::syscalls::process::COPY_BASED_FORK {
        disable_pointer_authentication();
    }
    run_with_seccomp(cli_args, SeccompScope::AllThreads)
}

/// Checks that the standard streams refer to the null device, as the broker starts release
/// runners.
///
/// The guest can use the runner's descriptors through raw system calls, so a standard stream
/// connected to a terminal, pipe, or socket would let it read or send data the broker never sees.
fn ensure_null_standard_streams() -> Result<()> {
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: `stat` is plain data, for which all zeros is valid.
        let mut status: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: `status` is writable storage for one `stat`.
        if unsafe { libc::fstat(fd, &raw mut status) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to inspect standard descriptor {fd}"));
        }
        let is_null_device =
            status.st_mode & libc::S_IFMT == libc::S_IFCHR && status.st_rdev == libc::makedev(1, 3);
        anyhow::ensure!(
            is_null_device,
            "standard descriptor {fd} must refer to /dev/null"
        );
    }
    Ok(())
}

/// Disables pointer-authentication address keys for this thread and threads it creates later.
///
/// A copy-based fork child continues in a fresh runner, whose `exec` chose new keys, so return
/// addresses the parent signed would fail to authenticate. Disabled keys leave pointers unsigned
/// in every runner. A native fork child inherits its parent's keys, so without copy-based fork
/// they stay enabled. The generic key cannot be disabled.
///
/// Frames that signed their return address before the call must not return.
#[cfg(target_arch = "aarch64")]
fn disable_pointer_authentication() {
    let keys =
        libc::PR_PAC_APIAKEY | libc::PR_PAC_APIBKEY | libc::PR_PAC_APDAKEY | libc::PR_PAC_APDBKEY;
    // SAFETY: no frame that signed its return address before this call returns.
    let result = unsafe { libc::prctl(libc::PR_PAC_SET_ENABLED_KEYS, keys, 0, 0, 0) };
    // Failure means no pointer authentication or no kernel support; nothing to do either way.
    let _ = result;
}

/// Like [`run`], but the seccomp filter confines only the calling thread and
/// threads it creates afterward, leaving the broker's threads unconfined.
///
/// # Panics
///
/// See [`run`].
pub fn run_in_broker_process(cli_args: CliArgs) -> Result<i32> {
    run_with_seccomp(cli_args, SeccompScope::CallingThread)
}

fn run_with_seccomp(cli_args: CliArgs, seccomp_scope: SeccompScope) -> Result<i32> {
    if cli_args.broker_proxy_url.is_some() && cli_args.broker_control_channel.is_none() {
        return Err(anyhow!(
            "--broker-proxy-url requires --broker-control-channel"
        ));
    }
    // An out-of-process release runner, unlike a debug one, keeps no host endpoint for
    // diagnostics. An in-process runner shares the broker's descriptors.
    if seccomp_scope == SeccompScope::AllThreads && !cfg!(debug_assertions) {
        ensure_null_standard_streams()?;
    }

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_timer(tracing_subscriber::fmt::time::uptime())
        .with_level(true)
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .with_env_var("LITEBOX_LOG")
                .from_env_lossy(),
        )
        .init();

    let control_socket_path = cli_args
        .broker_control_channel
        .as_deref()
        .context("file operations require --broker-control-channel")?;
    let (connection, startup) =
        litebox_platform_linux_userland::with_guest_signals_blocked(|| {
            broker::connect(control_socket_path)
        })?;
    // The platform replaces some of these dispositions with its own handlers.
    let inherited_ignored_signals = inherited_ignored_signals();
    // TODO(jb): Clean up platform initialization once we have https://github.com/MSRSSP/litebox/issues/24
    let platform = Platform::new();
    #[cfg(target_arch = "x86_64")]
    platform.set_guest_tls_mode(litebox_platform_linux_userland::GuestTlsMode::Linux);

    let mut broker_positional_io_fds = Vec::new();
    let mut broker_shutdown_fds = Vec::new();
    let broker::BrokerConnection {
        local: broker_local,
        notifications: broker_notifications,
        coordinator: broker_association_coordinator,
        positional_io_fds,
        shutdown_fd,
        shared_object_channel,
        process_image,
    } = connection;
    broker_positional_io_fds.extend(positional_io_fds);
    broker_shutdown_fds.push(shutdown_fd);
    let shared_object_fd = shared_object_channel.as_raw_fd();
    platform.set_shared_object_channel(shared_object_channel);
    let (litebox, process_id, initial_thread) =
        litebox::LiteBox::new_process_with_broker_local(platform, broker_local);
    if let Some(reader) = litebox.broker_clock_reader() {
        platform.set_broker_clock_reader(reader);
    }
    let process_id = i32::try_from(process_id.0).context("process ID does not fit Linux pid_t")?;
    broker_association_coordinator.install_dispatch(litebox.broker_failure_dispatcher());
    litebox_platform_linux_userland::with_guest_signals_blocked(|| {
        broker::start_notification_receiver(
            broker_notifications,
            broker_association_coordinator,
            litebox.broker_notification_dispatcher(),
        )
    })?;
    // A runner whose broker descriptors a clone could not recreate, such as one started from a
    // process image, forks only by copying, if available.
    let native_fork_stream_fd = (seccomp_scope == SeccompScope::AllThreads
        && std::env::var_os("LITEBOX_DISABLE_NATIVE_FORK").is_none()
        && positional_io_fds == NATIVE_FORK_POSITIONAL_IO_FDS
        && shared_object_fd == NATIVE_FORK_SHARED_OBJECT_FD
        && shutdown_fd == NATIVE_FORK_SHUTDOWN_FD)
        .then_some(NATIVE_FORK_STREAM_FD);
    let shim_builder =
        litebox_shim_linux::LinuxShimBuilder::new_with_litebox(platform, litebox, process_id);
    let shim_builder = if native_fork_stream_fd.is_some() {
        NativeForkRunner::install(shim_builder, platform)
    } else {
        shim_builder
    };
    let shim = shim_builder.build();
    let startup = match startup {
        Some(startup) => Some(
            LinuxProcessStartup::decode(&startup.payload)
                .context("invalid child Linux process startup")?,
        ),
        None => None,
    };
    let (task_params, prog_path, argv, envp) = match startup {
        Some(LinuxProcessStartup::Fork(startup)) => {
            // The process image is loaded before seccomp forbids inspecting it.
            let program = restore_fork(&shim, *startup, initial_thread, process_image)?;
            litebox_platform_linux_userland::LinuxUserland::enable_seccomp_filter(
                &broker_positional_io_fds,
                &broker_shutdown_fds,
                seccomp_scope,
                native_fork_stream_fd,
                Some(shared_object_fd),
            );
            return Ok(run_program(&shim, program));
        }
        Some(LinuxProcessStartup::Program(startup)) => {
            let LinuxProgramStartup {
                uid,
                euid,
                gid,
                egid,
                blocked_signals,
                ignored_signals,
                pending_signals,
                umask,
                resource_limits,
                no_new_privs,
                #[cfg(target_arch = "aarch64")]
                sve_vl_inherit,
                path,
                execfn,
                argv,
                envp,
            } = *startup;
            (
                litebox_common_linux::TaskParams {
                    pid: process_id,
                    uid,
                    euid,
                    gid,
                    egid,
                    blocked_signals,
                    ignored_signals,
                    pending_signals,
                    inherited: true,
                    cwd: None,
                    umask: Some(umask),
                    resource_limits: Some(resource_limits),
                    no_new_privs,
                    #[cfg(target_arch = "aarch64")]
                    sve_vl_inherit,
                    execfn: Some(execfn),
                },
                path,
                argv,
                envp,
            )
        }
        None => {
            let prog_path = cli_args
                .program_and_arguments
                .first()
                .context("program path missing")?
                .clone();
            if !prog_path.starts_with('/') {
                anyhow::bail!(
                    "program path must be absolute (e.g., /usr/bin/ls), got: {prog_path}"
                );
            }
            let argv = cli_args
                .program_and_arguments
                .iter()
                .map(|value| std::ffi::CString::new(value.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .context("invalid program argument")?;
            let proxy_url = cli_args.broker_proxy_url;
            let mut environment = cli_args.environment_variables;
            if cli_args.forward_environment_variables {
                environment.extend(std::env::vars().map(|(key, value)| format!("{key}={value}")));
            }
            apply_broker_proxy_environment(&mut environment, proxy_url.as_deref());
            let envp = environment
                .iter()
                .map(|value| std::ffi::CString::new(value.as_bytes()))
                .collect::<Result<Vec<_>, _>>()
                .context("invalid environment variable")?;
            (
                litebox_common_linux::TaskParams {
                    pid: process_id,
                    uid: cli_args.guest_uid,
                    euid: cli_args.guest_uid,
                    gid: cli_args.guest_gid,
                    egid: cli_args.guest_gid,
                    blocked_signals: SigSet::empty(),
                    ignored_signals: inherited_ignored_signals,
                    pending_signals: PendingSignalQueues::default(),
                    inherited: false,
                    cwd: None,
                    umask: None,
                    resource_limits: None,
                    no_new_privs: false,
                    #[cfg(target_arch = "aarch64")]
                    sve_vl_inherit: false,
                    execfn: None,
                },
                prog_path,
                argv,
                envp,
            )
        }
    };

    litebox_platform_linux_userland::LinuxUserland::enable_seccomp_filter(
        &broker_positional_io_fds,
        &broker_shutdown_fds,
        seccomp_scope,
        native_fork_stream_fd,
        Some(shared_object_fd),
    );

    let program = shim.load_program(task_params, initial_thread, &prog_path, argv, envp)?;
    Ok(run_program(&shim, program))
}

/// Returns the signals this process inherited as ignored, which the initial program keeps, as it
/// would across `execve`.
///
/// `SIGPIPE` is left out because the Rust runtime ignores it at startup, hiding the launcher's
/// disposition.
fn inherited_ignored_signals() -> SigSet {
    let mut ignored = SigSet::empty();
    for signal in !SigSet::empty() {
        if signal == Signal::SIGPIPE {
            continue;
        }
        // SAFETY: `sigaction` is plain data, for which all zeros is valid.
        let mut action: libc::sigaction = unsafe { core::mem::zeroed() };
        // SAFETY: a null new action only reads the current disposition into `action`.
        let result =
            unsafe { libc::sigaction(signal.as_i32(), core::ptr::null(), &raw mut action) };
        // Signals the C library reserves for itself fail and are never ignored.
        if result == 0 && action.sa_sigaction == libc::SIG_IGN {
            ignored.add(signal);
        }
    }
    ignored
}

/// Runs the loaded `program` until it exits, returning its exit code.
fn run_program(
    shim: &litebox_shim_linux::LinuxShim<Platform>,
    program: litebox_shim_linux::LoadedProgram<Platform>,
) -> i32 {
    #[cfg(feature = "lock_tracing")]
    litebox::sync::start_recording();

    let platform = shim.platform();
    // SAFETY: The loaded program provides the guest entrypoints and initializes the context.
    unsafe {
        platform.run_initial_thread(
            program.entrypoints,
            &mut litebox_common_linux::PtRegs::default(),
        );
    }
    // The guest's other threads may outlive its first thread, which ran here, so the host must
    // deliver guest signals (e.g., an alarm's) to them rather than to this thread.
    litebox_platform_linux_userland::with_guest_signals_blocked(|| {
        let exit_status = program.process.wait_for_exit_status();
        #[cfg(feature = "lock_tracing")]
        {
            litebox::sync::stop_recording();
            let events = litebox::sync::flush_to_jsonl();
            if !events.is_empty() {
                use std::io::Write;
                if let Ok(mut file) = std::fs::File::create("/tmp/locks.jsonl") {
                    for line in &events {
                        let _ = writeln!(file, "{line}");
                    }
                }
            }
        }

        // The shell exit code cannot tell a signal death from an exit with code
        // 128+signal, so report the guest status for the parent to observe. If the
        // report fails, the broker falls back to the runner's host exit status.
        let _ = shim.litebox().report_exit_status(exit_status);
        program.process.wait_for_unix_shell_exit_code()
    })
}

/// Continues the process a parent duplicated by `fork`, whose memory contents are in
/// `process_image`, if any.
fn restore_fork(
    shim: &litebox_shim_linux::LinuxShim<Platform>,
    startup: LinuxForkStartup,
    initial_thread: litebox::thread::Thread,
    process_image: Option<std::os::fd::OwnedFd>,
) -> Result<litebox_shim_linux::LoadedProgram<Platform>> {
    let process_image = process_image
        .map(|image| {
            let image = std::fs::File::from(image);
            let len = image.metadata()?.len();
            std::io::Result::Ok((image, len))
        })
        .transpose()
        .context("failed to inspect the process image")?;
    shim.restore_fork(startup, initial_thread, |offset, pages| {
        let Some((image, image_len)) = &process_image else {
            return Ok(());
        };
        map_process_image(image, *image_len, offset, pages).map_err(|error| {
            error
                .raw_os_error()
                .and_then(|errno| litebox_common_linux::errno::Errno::try_from(errno).ok())
                .unwrap_or(litebox_common_linux::errno::Errno::EIO)
        })
    })
    .context("failed to continue the forked process")
}

/// Maps `image`, which is `image_len` bytes long, privately over the page-aligned whole `pages`
/// from `offset`, so they share the image's memory until written instead of copying it.
///
/// The pages start zero-filled, and those past the image's end stay so, as accessing a mapping
/// there would fault.
fn map_process_image(
    image: &std::fs::File,
    image_len: u64,
    offset: u64,
    pages: &mut [u8],
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let Some(available) = image_len.checked_sub(offset).filter(|&len| len > 0) else {
        return Ok(());
    };
    let len = usize::try_from(available).map_or(pages.len(), |len| len.min(pages.len()));
    let offset = libc::off_t::try_from(offset)
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EOVERFLOW))?;
    // SAFETY: `pages` is exclusively borrowed and page-aligned, and the readable and writable
    // private mapping replacing its first `len` bytes keeps them valid, only changing their
    // contents.
    let mapped = unsafe {
        libc::mmap(
            pages.as_mut_ptr().cast(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            image.as_raw_fd(),
            offset,
        )
    };
    if mapped == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn apply_broker_proxy_environment(environment: &mut Vec<String>, proxy_url: Option<&str>) {
    environment.retain(|entry| {
        let key = entry
            .split_once('=')
            .map_or(entry.as_str(), |(key, _value)| key);
        proxy_url.is_none()
            || !MANAGED_PROXY_ENV_KEYS
                .iter()
                .any(|managed| managed.eq_ignore_ascii_case(key))
    });

    if let Some(proxy_url) = proxy_url {
        for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"] {
            environment.push(format!("{key}={proxy_url}"));
        }
        environment.push("NO_PROXY=".to_owned());
        environment.push("no_proxy=".to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programmatic_proxy_url_requires_broker_channel() {
        let mut args = CliArgs::try_parse_from(["runner", "/bin/true"]).unwrap();
        args.broker_proxy_url = Some("http://10.0.2.1:49152".to_owned());

        let error = run(args).unwrap_err();

        assert_eq!(
            error.to_string(),
            "--broker-proxy-url requires --broker-control-channel"
        );
    }

    #[test]
    fn child_runner_cli_does_not_require_root_program() {
        let args = CliArgs::try_parse_from([
            "runner",
            "--unstable",
            "--broker-control-channel",
            "/tmp/broker.sock",
        ])
        .unwrap();

        assert_eq!(args.program_and_arguments, [] as [String; 0]);
    }

    #[test]
    fn broker_proxy_replaces_proxy_environment() {
        let mut environment = vec![
            "PATH=/bin".to_owned(),
            "HTTPS_PROXY=http://wrong.example:8080".to_owned(),
            "No_Proxy=*".to_owned(),
            "ALL_PROXY=http://wrong.example:8080".to_owned(),
        ];

        apply_broker_proxy_environment(&mut environment, Some("http://10.0.2.1:49152"));

        assert_eq!(
            environment,
            [
                "PATH=/bin",
                "HTTP_PROXY=http://10.0.2.1:49152",
                "http_proxy=http://10.0.2.1:49152",
                "HTTPS_PROXY=http://10.0.2.1:49152",
                "https_proxy=http://10.0.2.1:49152",
                "NO_PROXY=",
                "no_proxy=",
            ]
        );
    }
}
