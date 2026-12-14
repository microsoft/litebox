// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Restrict this crate to only work on Windows. For now, we are restricting this to only x86-64
// Windows, but we _may_ allow for more in the future, if we find it useful to do so.
#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

extern crate alloc;

use anyhow::{Context as _, Result};
use clap::Parser;
use litebox::platform::{ForkError, ProcessHandle as _, ProcessProvider};
use litebox::process::ProcessError;
use litebox_broker_local_userland as broker;
use litebox_broker_protocol::authority::DomainId;
use litebox_common_linux::IdentityDomains;
use litebox_common_linux::program_startup::{LinuxProcessStartup, LinuxProgramStartup};
use litebox_platform_windows_userland::{GuestTlsMode, WindowsUserland};
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;

use litebox_broker_transport_windows_userland::existing_runner::{
    ExistingRunnerDescriptor, unique_control_channel,
};

type Platform = WindowsUserland<{ litebox_common_linux::PAGE_SIZE }>;

/// As other LiteBox Linux runners: a stable, non-root guest identity.
const DEFAULT_GUEST_UID: u32 = 1000;
const DEFAULT_GUEST_GID: u32 = 1000;

#[derive(Clone)]
struct NativeForkRunner {
    memory: Arc<litebox_shim_linux::MemoryManager<Platform>>,
    domains: IdentityDomains,
}

impl NativeForkRunner {
    /// Configures `builder` to start native fork children.
    fn install(
        builder: litebox_shim_linux::LinuxShimBuilder<Platform>,
        domains: IdentityDomains,
    ) -> litebox_shim_linux::LinuxShimBuilder<Platform> {
        // SAFETY: `run_child` abandons the copied task, resets platform state,
        // and reconnects to the broker before running the guest in a fresh shim.
        unsafe { builder.with_native_fork_runner(|memory| Self { memory, domains }) }
    }

    /// Bootstraps the clone on its rewound stack and runs the guest to its exit.
    ///
    /// # Safety
    ///
    /// As for [`litebox_shim_linux::syscalls::process::ForkRunner::run_child`].
    unsafe fn continue_child(&self, control_pipe: std::ffi::OsString) -> ! {
        // SAFETY: RtlCloneUserProcess cloned only this thread, and this path never returns through
        // the copied parent task or its registration guard.
        let status = match unsafe { Platform::prepare_fork_child() }
            .context("failed to prepare native fork child")
            .and_then(|()| self.bootstrap_child(&control_pipe))
        {
            Ok(status) => status,
            Err(error) => {
                litebox_util_log::error!("native fork child bootstrap failed: {error:#}");
                127
            }
        };
        // Skip CRT and DLL teardown of state copied from the multithreaded parent runtime.
        // SAFETY: This is a clone whose copied runtime must not be torn down.
        unsafe { litebox_platform_windows_userland::process::exit_fork_child(status) }
    }

    /// Rebuilds the runtime in a clone and returns the guest's exit status.
    fn bootstrap_child(&self, control_pipe: &std::ffi::OsStr) -> Result<i32> {
        let platform = Platform::new();
        Platform::set_guest_tls_mode(GuestTlsMode::Linux);
        let (connection, startup) = broker::connect(control_pipe)?;
        let broker::BrokerConnection {
            local,
            notifications,
            process_image,
        } = connection;
        if process_image.is_some() {
            anyhow::bail!("native fork child unexpectedly received a process image");
        }
        let (litebox, process_id, initial_thread) =
            litebox::LiteBox::new_process_with_broker_local(platform, local);
        let process_id =
            i32::try_from(process_id.0).context("process ID does not fit Linux pid_t")?;
        broker::start_notification_receiver(
            notifications,
            litebox.broker_notification_dispatcher(),
            litebox.broker_failure_dispatcher(),
        )?;
        // SAFETY: Sibling guests were paused with memory-manager locks released before the
        // clone. The fresh platform supports the inherited mappings, and the old runtime is
        // abandoned.
        let builder = unsafe {
            litebox_shim_linux::LinuxShimBuilder::new_for_native_fork(
                platform,
                litebox,
                process_id,
                self.domains,
                Arc::clone(&self.memory),
            )
        };
        let shim = Self::install(builder, self.domains).build();
        let startup = startup.context("native fork child has no startup data")?;
        // SAFETY: The startup describes this clone, whose inherited memory manager the fresh shim
        // now owns; this path never returns to the copied parent runtime.
        let program =
            unsafe { shim.restore_fork_from_native_clone(&startup.payload, initial_thread) }
                .context("failed to restore native fork state")?;
        Ok(run_guest(&shim, program))
    }
}

impl litebox_shim_linux::syscalls::process::ForkRunner<Platform> for NativeForkRunner {
    type ControlChannel = std::ffi::OsString;

    fn create_control_channel(
        &self,
        _child: &litebox::process::PendingChild,
    ) -> Result<std::ffi::OsString, ForkError<ProcessError>> {
        Ok(unique_control_channel())
    }
    fn encode_runner_descriptor(
        &self,
        process: &<Platform as ProcessProvider>::ProcessHandle,
        control_pipe: &std::ffi::OsString,
    ) -> Result<Vec<u8>, ProcessError> {
        let process_id = process.process_id().map_err(|error| {
            litebox_util_log::error!("failed to identify native fork child: {error}");
            ProcessError::ServiceFailed
        })?;
        ExistingRunnerDescriptor {
            process_handle: process.as_raw_handle() as usize as u64,
            process_id,
            control_channel: control_pipe.clone(),
        }
        .encode()
        .map_err(|_| ProcessError::OutOfMemory)
    }

    unsafe fn run_child(&self, control_pipe: std::ffi::OsString) -> ! {
        let runner = self.clone();
        let continue_child = move || -> core::convert::Infallible {
            // SAFETY: `run_child`'s caller meets `continue_child`'s requirements.
            unsafe { runner.continue_child(control_pipe) }
        };
        // SAFETY: The clone contains only this thread, which abandons the copied runtime frames.
        unsafe { litebox_platform_windows_userland::process::rewind_stack_and_run(continue_child) }
    }
}

/// Run Linux programs with LiteBox on unmodified Windows.
///
/// The program binary and all its dependencies must be available in the
/// broker-owned file system.
#[derive(Parser, Debug)]
pub struct CliArgs {
    /// The program and arguments passed to it (e.g., `/bin/ls --color`).
    ///
    /// The program path refers to a path inside the broker-owned file system.
    /// All binaries must be pre-rewritten with the syscall rewriter. This is
    /// omitted when the broker starts this runner for a forked or exec'd child,
    /// which gets what to run from the broker instead.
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
    #[arg(
        long = "guest-uid",
        value_name = "UID",
        default_value_t = DEFAULT_GUEST_UID,
        value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX)),
        requires = "unstable",
        help_heading = "Unstable Options"
    )]
    pub guest_uid: u32,
    /// The guest group ID the program runs as, both real and effective.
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
    /// Broker-supplied Windows named-pipe path for the local control channel.
    #[arg(
        long = "broker-control-channel",
        value_name = "PIPE_NAME",
        hide = true,
        requires = "unstable",
        help_heading = "Unstable Options"
    )]
    pub broker_control_channel: Option<std::ffi::OsString>,
    /// Broker-supplied proxy URL for managed HTTP and HTTPS egress.
    #[arg(
        long = "broker-proxy-url",
        value_name = "URL",
        hide = true,
        requires = "broker_control_channel",
        help_heading = "Unstable Options"
    )]
    pub broker_proxy_url: Option<String>,
    /// Broker-supplied domain of the owners that guest user IDs name.
    #[arg(
        long = "broker-owner-domain",
        value_name = "DOMAIN",
        hide = true,
        requires = "broker_control_channel",
        help_heading = "Unstable Options"
    )]
    pub broker_owner_domain: Option<u32>,
    /// Broker-supplied domain of the groups that guest group IDs name.
    #[arg(
        long = "broker-group-domain",
        value_name = "DOMAIN",
        hide = true,
        requires = "broker_control_channel",
        help_heading = "Unstable Options"
    )]
    pub broker_group_domain: Option<u32>,
}

/// Run Linux programs with LiteBox on unmodified Windows
///
/// # Panics
///
/// Can panic if any particulars of the environment are not set up as expected. Ideally, would not
/// panic. If it does actually panic, then ping the authors of LiteBox, and likely a better error
/// message could be thrown instead.
pub fn run(cli_args: CliArgs) -> Result<()> {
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

    let platform = Platform::new();
    Platform::set_guest_tls_mode(GuestTlsMode::Linux);
    let control_pipe = cli_args
        .broker_control_channel
        .as_deref()
        .context("file operations require --broker-control-channel")?;
    let domains = IdentityDomains::new(
        DomainId(
            cli_args
                .broker_owner_domain
                .context("file operations require --broker-owner-domain")?,
        ),
        DomainId(
            cli_args
                .broker_group_domain
                .context("file operations require --broker-group-domain")?,
        ),
    )
    .context("--broker-owner-domain and --broker-group-domain must differ and be nonzero")?;
    let (connection, startup) = broker::connect(control_pipe)?;
    let broker::BrokerConnection {
        local,
        notifications,
        process_image,
    } = connection;
    let (litebox, process_id, initial_thread) =
        litebox::LiteBox::new_process_with_broker_local(platform, local);
    let process_id = i32::try_from(process_id.0).context("process ID does not fit Linux pid_t")?;
    broker::start_notification_receiver(
        notifications,
        litebox.broker_notification_dispatcher(),
        litebox.broker_failure_dispatcher(),
    )?;
    let shim_builder = litebox_shim_linux::LinuxShimBuilder::new_with_litebox(
        platform, litebox, process_id, domains,
    );
    let shim_builder = if std::env::var_os("LITEBOX_DISABLE_NATIVE_FORK").is_none() {
        NativeForkRunner::install(shim_builder, domains)
    } else {
        shim_builder
    };

    let shim = shim_builder.build();
    let startup = startup
        .map(|startup| LinuxProcessStartup::decode(&startup.payload))
        .transpose()
        .context("invalid child Linux process startup")?;
    let (task_params, prog_path, argv, envp) = match startup {
        Some(LinuxProcessStartup::Fork(startup)) => {
            // The child continues at its parent's syscall entry point in this runner. Windows
            // shares an executable's relocated image among running instances, so this runner
            // normally loads where its live parent's did; `restore_fork` rejects it otherwise.
            let program = shim
                .restore_fork(*startup, initial_thread, |offset, pages| {
                    process_image.as_ref().map_or(Ok(()), |image| {
                        image
                            .read(offset, pages)
                            .map_err(|_| litebox_common_linux::errno::Errno::EIO)
                    })
                })
                .context("failed to continue the forked process")?;
            drop(process_image);
            run_program(&shim, program)
        }
        Some(LinuxProcessStartup::Program(startup)) => {
            let LinuxProgramStartup {
                uid,
                euid,
                gid,
                egid,
                groups,
                blocked_signals,
                ignored_signals,
                pending_signals,
                umask,
                resource_limits,
                no_new_privs,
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
                    groups,
                    blocked_signals,
                    ignored_signals,
                    pending_signals,
                    inherited: true,
                    cwd: None,
                    umask: Some(umask),
                    resource_limits: Some(resource_limits),
                    no_new_privs,
                    execfn: Some(execfn),
                },
                path,
                argv,
                envp,
            )
        }
        None => {
            // The program path is a Unix-style path inside the tar archive.
            let prog_path = cli_args
                .program_and_arguments
                .first()
                .context("program path missing")?
                .clone();
            let argv = cli_args
                .program_and_arguments
                .iter()
                .map(|x| std::ffi::CString::new(x.bytes().collect::<Vec<u8>>()).unwrap())
                .collect();
            let mut environment = cli_args.environment_variables;
            if cli_args.forward_environment_variables {
                environment.extend(std::env::vars().map(|(key, value)| format!("{key}={value}")));
            }
            if let Some(proxy_url) = &cli_args.broker_proxy_url {
                litebox_common_linux::proxy_environment::apply(&mut environment, proxy_url);
            }
            let envp = environment
                .iter()
                .map(|x| std::ffi::CString::new(x.bytes().collect::<Vec<u8>>()).unwrap())
                .collect();
            (
                litebox_common_linux::TaskParams {
                    pid: process_id,
                    uid: cli_args.guest_uid,
                    gid: cli_args.guest_gid,
                    euid: cli_args.guest_uid,
                    egid: cli_args.guest_gid,
                    groups: Vec::new(),
                    blocked_signals: litebox_common_linux::signal::SigSet::empty(),
                    ignored_signals: litebox_common_linux::signal::SigSet::empty(),
                    pending_signals:
                        litebox_common_linux::program_startup::PendingSignalQueues::default(),
                    inherited: false,
                    cwd: None,
                    umask: None,
                    resource_limits: None,
                    no_new_privs: false,
                    execfn: None,
                },
                prog_path,
                argv,
                envp,
            )
        }
    };

    let program = shim
        .load_program(task_params, initial_thread, &prog_path, argv, envp)
        .unwrap();
    run_program(&shim, program)
}

/// Runs the loaded `program` until it exits, then exits this runner.
fn run_program(
    shim: &litebox_shim_linux::LinuxShim<Platform>,
    program: litebox_shim_linux::LoadedProgram<Platform>,
) -> ! {
    std::process::exit(run_guest(shim, program))
}

/// Runs the loaded `program` until it exits and returns the runner's exit status.
fn run_guest(
    shim: &litebox_shim_linux::LinuxShim<Platform>,
    program: litebox_shim_linux::LoadedProgram<Platform>,
) -> i32 {
    // SAFETY: The entry points belong to `shim`, which outlives the guest thread.
    unsafe {
        litebox_platform_windows_userland::run_thread(
            program.entrypoints,
            &mut litebox_common_linux::PtRegs::default(),
        );
    }
    // Report the guest status for the parent to observe. If the report fails,
    // the broker falls back to the runner's host exit status.
    let _ = shim
        .litebox()
        .report_exit_status(program.process.wait_for_exit_status());
    program.process.wait()
}
