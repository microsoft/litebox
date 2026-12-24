// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Windows-userland broker launcher.

use std::error::Error;
use std::ffi::OsString;
use std::io::Result as IoResult;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use clap::Parser as _;
use litebox_broker_core::{BrokerCoreLimits, BrokerProcess, ObjectRights, PolicyEngine};
use litebox_broker_platform_windows_userland::WindowsSyncPrimitivesProvider;
use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE;
use litebox_broker_transport_windows_userland::named_pipe::{
    WindowsNamedPipeHostSetupChannel, WindowsNamedPipeListener, WindowsNamedPipeStream,
    validate_client_process,
};
use litebox_broker_transport_windows_userland::shared_memory::WindowsSharedMemory;
use litebox_broker_userland::stdio::UserlandStdioProvider;

use super::{SETUP_TIMEOUT, configured_socket_policy};

pub(super) fn run(
    mut args: super::CliArgs,
    stdio: Arc<UserlandStdioProvider>,
) -> Result<(), Box<dyn Error>> {
    let proxy = super::egress_proxy::ManagedEgressProxy::start(&mut args)?;
    let proxy_url = proxy
        .as_ref()
        .map(super::egress_proxy::ManagedEgressProxy::url);

    let policy = PolicyEngine::with_host_guaranteed_rights(ObjectRights::all())
        .with_socket_policy(configured_socket_policy(
            &args.allow_tcp_destination,
            &args.allow_udp_destination,
        )?)
        .with_process_duplication_enabled(args.allow_process_duplication)
        .with_tcp_interception_port(
            args.pod_sidecar
                .as_ref()
                .and_then(|sidecar| sidecar.outbound),
        )
        .with_vsock_policy(super::configured_vsock_policy(args.vsock_uds.is_some()));
    let limits = BrokerCoreLimits::DEFAULT;
    let fs = super::create_file_service::<WindowsSyncPrimitivesProvider>(
        args.fs_initial_files.as_deref(),
        args.pod_archive,
        &args.mounts,
        &args.read_only_mounts,
        limits.max_shared_files,
        stdio,
    )?;
    // The bridge runs until `run` returns.
    let (core, _vsock) = super::build_broker(policy, limits, &args)?;
    let pid_namespace = super::create_pid_namespace(&core, &args)?;

    if args.in_process_runner {
        debug_assert!(args.unstable);
        let control_pipe = unique_control_pipe_name();
        let control_listener = WindowsNamedPipeListener::bind(&control_pipe)?;
        crate::with_in_process_root(&args, &core, pid_namespace, fs, None, |root| {
            run_runner_in_process(
                &args,
                &control_pipe,
                proxy_url.as_deref(),
                root,
                control_listener,
            )
        })
    } else {
        crate::run_runner_instance(&args, proxy_url.as_deref(), &core, pid_namespace, fs, None)
    }
}

fn run_runner_in_process(
    args: &super::CliArgs,
    control_pipe: &std::ffi::OsStr,
    proxy_url: Option<&str>,
    root: &Arc<BrokerProcess>,
    control_listener: WindowsNamedPipeListener,
) -> Result<(), Box<dyn Error>> {
    let runner_args = litebox_runner_windows_userland::CliArgs::try_parse_from(
        std::iter::once(OsString::from("litebox-runner-windows-userland")).chain(
            crate::runner_command_arguments(args, control_pipe, proxy_url),
        ),
    )?;
    let runner = std::thread::Builder::new()
        .name("litebox-runner".to_owned())
        .spawn(move || {
            litebox_runner_windows_userland::run(runner_args).map_err(|error| format!("{error:#}"))
        })?;
    let association_result = serve_runner_in_process(root, control_listener, &runner);
    crate::finish_in_process_runner(runner, association_result)
}

fn serve_runner_in_process(
    root: &Arc<BrokerProcess>,
    mut control_listener: WindowsNamedPipeListener,
    runner: &JoinHandle<super::InProcessRunnerResult>,
) -> IoResult<()> {
    let setup_deadline = Instant::now() + SETUP_TIMEOUT;
    let control_stream = crate::accept_runner_channel(
        setup_deadline,
        "control",
        || Ok(runner.is_finished().then(|| "thread stopped".to_owned())),
        || control_listener.try_accept(),
    )?;
    validate_client_process(&control_stream, std::process::id())?;
    serve_control_stream(
        root,
        control_stream,
        setup_deadline,
        |channel, shared_memory, control_memory| {
            channel.send_shared_memory_to_current_process(shared_memory)?;
            channel.send_shared_memory_to_current_process(control_memory)?;
            channel.send_process_image(None)
        },
    )
}

fn serve_control_stream(
    root: &Arc<BrokerProcess>,
    control_stream: WindowsNamedPipeStream,
    setup_deadline: Instant,
    send_shared_memory: impl FnOnce(
        &mut WindowsNamedPipeHostSetupChannel,
        &WindowsSharedMemory,
        &WindowsSharedMemory,
    ) -> IoResult<()>,
) -> IoResult<()> {
    let control_channel =
        WindowsNamedPipeHostSetupChannel::from_host_guaranteed(control_stream, setup_deadline);
    litebox_broker_userland::runtime::serve_in_process_runner_association(
        root,
        control_channel,
        || WindowsSharedMemory::create(SHARED_BUFFER_POOL_SIZE),
        WindowsSharedMemory::create_control_ring,
        send_shared_memory,
        WindowsNamedPipeHostSetupChannel::into_active,
        None::<litebox_broker_userland::shared_objects::windows::SectionDelivery>,
    )
}

fn unique_control_pipe_name() -> OsString {
    let process_id = std::process::id();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(r"\\.\pipe\litebox-broker-{process_id}-{nonce}").into()
}
