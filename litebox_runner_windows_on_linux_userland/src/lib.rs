// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Restrict this crate to only work on Linux. For now, we are restricting this to only x86-64
// Linux, but we _may_ allow for more in the future, if we find it useful to do so.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

extern crate alloc;

use anyhow::{Context as _, Result};
use clap::Parser;
use litebox_broker_local_userland as broker;
use litebox_broker_protocol::authority::DomainId;
use litebox_platform_linux_userland::{GuestTlsMode, LinuxUserland};
use std::path::PathBuf;
use std::sync::Arc;

/// Run Windows PE programs with LiteBox on unmodified Linux.
///
/// The program binary and runtime files must be available in the broker-owned file system.
#[derive(Parser, Debug)]
pub struct CliArgs {
    /// The program and arguments passed to it (e.g., `/app/program.exe --help`).
    ///
    /// The program path refers to a path inside the broker-owned file system.
    #[arg(required = true, trailing_var_arg = true, value_hint = clap::ValueHint::CommandWithArguments)]
    pub program_and_arguments: Vec<String>,
    /// Environment variables passed to the program (`K=V` pairs; can be invoked multiple times).
    #[arg(long = "env")]
    pub environment_variables: Vec<String>,
    /// Forward the existing environment variables.
    #[arg(long = "forward-env")]
    pub forward_environment_variables: bool,
    /// Allow using unstable options.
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
    /// Broker-supplied domain of the guest's owner.
    #[arg(
        long = "broker-owner-domain",
        value_name = "DOMAIN",
        hide = true,
        requires = "broker_control_channel",
        help_heading = "Unstable Options"
    )]
    pub broker_owner_domain: Option<u32>,
    /// Broker-supplied domain of the guest's group.
    #[arg(
        long = "broker-group-domain",
        value_name = "DOMAIN",
        hide = true,
        requires = "broker_control_channel",
        help_heading = "Unstable Options"
    )]
    pub broker_group_domain: Option<u32>,
}

/// Run Windows PE programs with LiteBox on unmodified Linux.
pub fn run(cli_args: CliArgs) -> Result<()> {
    if cli_args.broker_proxy_url.is_some() {
        anyhow::bail!("managed broker proxy is not supported by this runner");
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

    if cli_args.unstable {
        litebox_util_log::warn!(
            "Windows PE on Linux runner is currently a skeleton; shim functionality is not implemented yet"
        );
    }

    let platform = LinuxUserland::new();
    platform.set_guest_tls_mode(GuestTlsMode::Windows);
    let control_socket = cli_args
        .broker_control_channel
        .as_deref()
        .context("file operations require --broker-control-channel")?;
    let (connection, startup) =
        litebox_platform_linux_userland::with_guest_signals_blocked(|| {
            broker::connect(control_socket)
        })?;
    if startup.is_some() {
        return Err(anyhow::anyhow!("unsupported child Windows process startup"));
    }
    let broker::BrokerConnection {
        local,
        notifications,
        coordinator,
        positional_io_fds: _broker_positional_io_fds,
        shutdown_fd: _broker_shutdown_fd,
        shared_object_channel,
        process_image: _broker_process_image,
    } = connection;
    platform.set_shared_object_channel(shared_object_channel);
    let (litebox, process_id, initial_thread) =
        litebox::LiteBox::new_process_with_broker_local(platform, local);
    let process_id = process_id.0 as usize;
    coordinator.install_dispatch(litebox.broker_failure_dispatcher());
    litebox_platform_linux_userland::with_guest_signals_blocked(|| {
        broker::start_notification_receiver(
            notifications,
            coordinator,
            litebox.broker_notification_dispatcher(),
        )
    })?;
    let subject = litebox_shim_windows::guest_subject(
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
    );
    let fs_context = litebox::fs::Context::new(Arc::new(
        litebox
            .register_subject(&subject)
            .context("failed to register the guest subject")?,
    ));
    let shim_builder = litebox_shim_windows::WindowsShimBuilder::new_with_litebox(
        platform,
        litebox,
        process_id,
        None,
        initial_thread,
        fs_context,
    );

    let (program_path, program_args) = cli_args
        .program_and_arguments
        .split_first()
        .context("program path missing - clap should have required at least one argument")?;

    let shim = shim_builder.build();
    let argv = std::iter::once(program_path.as_str())
        .chain(program_args.iter().map(String::as_str))
        .map(to_cstring)
        .collect::<Result<Vec<_>>>()
        .context("argv contained an interior NUL byte")?;
    let mut envp = cli_args
        .environment_variables
        .iter()
        .map(|s| to_cstring(s))
        .collect::<Result<Vec<_>>>()
        .context("--env value contained an interior NUL byte")?;
    if cli_args.forward_environment_variables {
        for (key, value) in std::env::vars() {
            envp.push(
                to_cstring(&format!("{key}={value}"))
                    .context("forwarded environment variable contained an interior NUL byte")?,
            );
        }
    }

    let program = shim
        .load_program(program_path, argv, envp)
        .context("failed to load Windows PE program")?;
    // SAFETY: `WindowsShimEntrypoints::init` populates `rip`/`rsp`/`eflags` inside
    // `run_thread` before the initial guest thread executes, so the `PtRegs::default()`
    // we hand in is fully initialized before any guest instruction runs.
    unsafe {
        litebox_platform_linux_userland::run_thread(
            program.entrypoints,
            &mut litebox_common_linux::PtRegs::default(),
        );
    }
    std::process::exit(program.process.wait())
}

fn to_cstring(s: &str) -> Result<std::ffi::CString> {
    std::ffi::CString::new(s.as_bytes()).map_err(Into::into)
}
