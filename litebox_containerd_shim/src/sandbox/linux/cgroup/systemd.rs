// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A scope adopts an existing process. The guardian waits for the start job and the limits
//! before spawning anything, so no broker process inherits the daemon's cgroup.

use std::ffi::OsString;
use std::io;
use std::time::Duration;

use futures_util::StreamExt as _;
use zbus::address::{
    Address,
    transport::{Transport, UnixSocket},
};
use zbus::connection::Builder;
use zbus::zvariant::{OwnedObjectPath, Value};

type Properties<'a> = Vec<(&'a str, Value<'a>)>;

/// Moves `pid` into the new scope `unit`, which systemd collects once it is empty.
pub(super) fn start(unit: &str, slice: &str, pid: u32) -> io::Result<()> {
    block_on(async {
        let manager = connect().await?;
        manager.call::<_, _, ()>("Subscribe", &()).await?;
        let mut jobs = manager
            .receive_signal_with_args("JobRemoved", &[(2, unit)])
            .await?;
        let mut removals = manager
            .receive_signal_with_args("UnitRemoved", &[(0, unit)])
            .await?;
        let job: OwnedObjectPath = loop {
            let properties: Properties<'_> = vec![
                ("Slice", slice.into()),
                ("PIDs", vec![pid].into()),
                ("Delegate", true.into()),
                ("DefaultDependencies", false.into()),
                ("CollectMode", "inactive-or-failed".into()),
                ("TasksMax", u64::MAX.into()),
            ];
            let auxiliary: Vec<(&str, Properties<'_>)> = Vec::new();
            match manager
                .call("StartTransientUnit", &(unit, "fail", properties, auxiliary))
                .await
            {
                // A restarted container reuses its name, perhaps before the old scope's collection.
                Err(zbus::Error::MethodError(name, _, _))
                    if name.as_str() == "org.freedesktop.systemd1.UnitExists" =>
                {
                    removals.next().await;
                }
                job => break job?,
            }
        };
        while let Some(signal) = jobs.next().await {
            let (_, path, _, status): (u32, OwnedObjectPath, String, String) =
                signal.body().deserialize()?;
            if path == job {
                return if status == "done" {
                    Ok(())
                } else {
                    Err(zbus::Error::Failure(format!("its start job: {status}")))
                };
            }
        }
        Err(zbus::Error::Failure("systemd disconnected".into()))
    })
}

pub(super) fn set(unit: &str, properties: &[(&str, u64)]) -> io::Result<()> {
    let properties: Properties<'_> = properties
        .iter()
        .map(|&(name, value)| (name, value.into()))
        .collect();
    block_on(async {
        let runtime = true;
        connect()
            .await?
            .call("SetUnitProperties", &(unit, runtime, properties))
            .await
    })
}

fn block_on(work: impl Future<Output = zbus::Result<()>>) -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), work).await })?
        .map_err(io::Error::other)
}

/// The system manager for the host's root, else the user's, as in runc.
async fn connect() -> zbus::Result<zbus::Proxy<'static>> {
    let uid = rustix::process::geteuid().as_raw();
    let map = super::super::uid_map()?;
    let host = map.lines().find_map(|line| {
        let mut fields = line
            .split_whitespace()
            .map(|field| field.parse::<u32>().ok());
        let (inside, outside, count) = (fields.next()??, fields.next()??, fields.next()??);
        let offset = uid.checked_sub(inside)?;
        (offset < count).then(|| outside + offset)
    });
    let Some(host) = host else {
        return Err(zbus::Error::Failure(format!("uid {uid} is unmapped")));
    };
    let set = |name| std::env::var_os(name).is_some();
    let address = if host == 0 {
        Address::system()?
    } else if set("DBUS_SESSION_BUS_ADDRESS") || set("XDG_RUNTIME_DIR") {
        Address::session()?
    } else {
        // zbus would use the namespace's uid.
        format!("unix:path=/run/user/{host}/bus").parse()?
    };
    let socket = match address.transport() {
        Transport::Unix(unix) => Some(unix.path()),
        _ => None,
    };
    let path = match socket {
        Some(UnixSocket::File(path)) => path.clone().into_os_string(),
        Some(UnixSocket::Abstract(name)) => {
            let mut path = OsString::from("\0");
            path.push(name);
            path
        }
        _ => return Err(zbus::Error::Address(format!("{address} is not a socket"))),
    };
    // zbus connects on a blocking thread, which would outlast the timeout if the queue is full.
    let socket = tokio::net::UnixStream::connect(path)
        .await
        .map_err(|err| zbus::Error::Failure(format!("cannot connect to {address}: {err}")))?;
    // The bus checks the claimed user against the socket's, which is the host's.
    let bus = Builder::unix_stream(socket).user_id(host).build().await?;
    // systemd would take the guardian's PID for another process's.
    let name = bus.unique_name().expect("a bus connection").to_owned();
    let pid = zbus::fdo::DBusProxy::new(&bus)
        .await?
        .get_connection_unix_process_id(name.into())
        .await?;
    if pid != std::process::id() {
        return Err(zbus::Error::Failure(
            "the shim is not in systemd's PID namespace".into(),
        ));
    }
    zbus::Proxy::new_owned(
        bus,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await
}
