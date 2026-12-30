// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The managed egress proxy, which serves `--allow-host`.

use std::io::{BufRead, BufReader, Error as IoError, ErrorKind, Result as IoResult};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use litebox_broker_core::socket::{HOST_GATEWAY_IPV4_ADDRESS, SocketAddressing};

use super::CliArgs;

const PROXY_SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// A running `litebox_egress_proxy`, listening at a port on the host's loopback, that serves
/// guests' HTTP and HTTPS proxy requests to the hosts `--allow-host` permits. Dropping it stops
/// the proxy.
pub(super) struct ManagedEgressProxy {
    child: Child,
    /// Where guests reach the proxy.
    address: SocketAddrV4,
}

impl ManagedEgressProxy {
    /// Starts the proxy if `args` has `--allow-host` rules, and adds the `--allow-tcp-destination`
    /// rule that lets guests reach it. On Linux, the proxy runs as `--runner-user`, if any: it
    /// serves the guest, as runners do.
    ///
    /// Call it before the broker opens any socket: on Windows, the proxy would otherwise inherit a
    /// socket the broker has just accepted but not yet made non-inheritable.
    pub(super) fn start(args: &mut CliArgs) -> IoResult<Option<Self>> {
        if args.allow_host.is_empty() {
            return Ok(None);
        }
        let executable = std::env::current_exe()?.with_file_name(format!(
            "litebox_egress_proxy{}",
            std::env::consts::EXE_SUFFIX
        ));
        let mut command = Command::new(executable);
        command
            .arg("--listen")
            .arg("127.0.0.1:0")
            .arg("--exit-on-stdin-close")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for allowed_host in &args.allow_host {
            command.arg("--allow-host").arg(allowed_host);
        }
        #[cfg(target_os = "linux")]
        if let Some(user) = args.runner_user {
            litebox_broker_userland::runner::set_host_user(&mut command, user);
        }

        // The proxy listens on the host's loopback. A host-addressed guest shares that loopback; an
        // isolated guest reaches it at its gateway address.
        let ip = match args.network {
            SocketAddressing::Isolated => HOST_GATEWAY_IPV4_ADDRESS,
            SocketAddressing::Host => Ipv4Addr::LOCALHOST,
        };
        let mut proxy = Self {
            child: command.spawn().map_err(|error| {
                IoError::new(
                    error.kind(),
                    format!("cannot start the egress proxy: {error}"),
                )
            })?,
            address: SocketAddrV4::new(ip, 0),
        };
        let stdout = proxy
            .child
            .stdout
            .take()
            .ok_or_else(|| IoError::other("egress proxy stdout was not piped"))?;
        let (sender, receiver) = sync_channel(1);
        let reader = std::thread::spawn(move || {
            let _ = sender.send(read_proxy_ready(stdout));
        });

        let readiness = match receiver.recv_timeout(PROXY_SETUP_TIMEOUT) {
            Ok(readiness) => readiness,
            Err(RecvTimeoutError::Timeout) => {
                return Err(IoError::new(
                    ErrorKind::TimedOut,
                    "timed out waiting for egress proxy readiness",
                ));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(IoError::other("egress proxy readiness reader stopped"));
            }
        };
        if reader.join().is_err() {
            return Err(IoError::other("egress proxy readiness reader panicked"));
        }
        let port = readiness?.port();
        match proxy.child.try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => {
                return Err(IoError::new(
                    ErrorKind::BrokenPipe,
                    format!("egress proxy exited after reporting readiness with {status}"),
                ));
            }
            Err(error) => return Err(error),
        }

        proxy.address.set_port(port);
        let rule = format!("{ip}/32:{port}")
            .parse()
            .map_err(|error: String| IoError::new(ErrorKind::InvalidData, error))?;
        args.allow_tcp_destination.push(rule);
        Ok(Some(proxy))
    }

    /// The URL at which guests reach the proxy.
    pub(super) fn url(&self) -> String {
        format!("http://{}", self.address)
    }
}

impl Drop for ManagedEgressProxy {
    fn drop(&mut self) {
        self.child.stdin.take();
        let deadline = Instant::now() + PROXY_SHUTDOWN_TIMEOUT;
        loop {
            match self.child.try_wait() {
                Ok(Some(_status)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(None) | Err(_) => break,
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_proxy_ready(stdout: ChildStdout) -> IoResult<SocketAddrV4> {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(IoError::new(
            ErrorKind::UnexpectedEof,
            "egress proxy exited before reporting readiness",
        ));
    }
    line.strip_prefix("READY ")
        .and_then(|value| value.trim_end().parse::<SocketAddrV4>().ok())
        .filter(|address| *address.ip() == Ipv4Addr::LOCALHOST && address.port() != 0)
        .ok_or_else(|| IoError::new(ErrorKind::InvalidData, "invalid egress proxy readiness"))
}
