// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A standalone, hostname-filtering HTTP and HTTPS egress proxy for LiteBox.
//!
//! Authorized hostnames are resolved on demand through the trusted host
//! resolver, then connected using the returned numeric addresses. Plain HTTP
//! requests are forwarded without buffering their bodies; HTTPS connections
//! use CONNECT tunnels that relay bytes without inspecting or terminating TLS.

extern crate alloc;

pub mod authority;
pub mod config;
pub mod connector;
pub mod policy;
pub mod proxy;

mod idle_timeout;

use std::io::{self, Write};
use std::net::SocketAddrV4;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::config::ProxyConfig;
use crate::connector::TcpUpstreamConnector;
use crate::proxy::ProxyState;

/// Runs the proxy: startup, readiness announcement, then serving.
pub async fn run(config: ProxyConfig) -> io::Result<()> {
    let listener = bind_listener(config.listen).await?;
    let local_address = listener.local_addr()?;
    let state = Arc::new(ProxyState::new(
        config.policy,
        Box::new(TcpUpstreamConnector),
    ));

    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "READY {local_address}")?;
        stdout.flush()?;
    }

    if config.exit_on_stdin_close {
        let (sender, stdin_closed) = oneshot::channel();
        std::thread::spawn(move || {
            let mut stdin = io::stdin().lock();
            let result = io::copy(&mut stdin, &mut io::sink()).map(|_read| ());
            let _ = sender.send(result);
        });
        tokio::select! {
            result = proxy::serve(listener, state) => result?,
            result = stdin_closed => {
                result.map_err(|_| io::Error::other("standard input watcher stopped"))??;
            }
        }
    } else {
        proxy::serve(listener, state).await?;
    }
    Ok(())
}

/// Opens the proxy's listener at `address`. While it listens, no other TCP socket can bind its
/// port at `address`, nor, except on Windows, at the wildcard address. On Windows it binds
/// exclusively, which also keeps out sockets that set `SO_REUSEADDR`, as host-addressed guest
/// sockets do; Winsock still lets another socket bind the port at the wildcard address, but the
/// broker refuses such a bind by a host-addressed guest.
#[cfg_attr(windows, allow(clippy::unused_async))]
async fn bind_listener(address: SocketAddrV4) -> io::Result<TcpListener> {
    #[cfg(windows)]
    {
        let socket = tokio::net::TcpSocket::new_v4()?;
        use_exclusively(&socket)?;
        socket.bind(address.into())?;
        // The backlog `TcpListener::bind` uses on Windows.
        socket.listen(128)
    }
    #[cfg(not(windows))]
    TcpListener::bind(address).await
}

/// Sets `SO_EXCLUSIVEADDRUSE` on `socket`.
#[cfg(windows)]
fn use_exclusively(socket: &tokio::net::TcpSocket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{
        SO_EXCLUSIVEADDRUSE, SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, setsockopt,
    };

    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    const I32_LENGTH: i32 = size_of::<i32>() as i32;

    // Every raw socket came from a `SOCKET`, so the cast loses nothing.
    #[allow(clippy::cast_possible_truncation)]
    let raw = socket.as_raw_socket() as SOCKET;
    let on = 1_i32;
    // SAFETY: `raw` is the live `socket`'s, and `on` outlives the call, which reads only it.
    let set = unsafe {
        setsockopt(
            raw,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const on).cast(),
            I32_LENGTH,
        )
    };
    if set == SOCKET_ERROR {
        // SAFETY: `WSAGetLastError` takes no arguments and only reads the calling thread's last
        // error.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}
