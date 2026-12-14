// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Diverting guests' outbound TCP connections to a sidecar proxy (see
//! [`PolicyEngine::with_tcp_interception_port`](crate::PolicyEngine::with_tcp_interception_port)).

use alloc::sync::{Arc, Weak};
use core::net::{Ipv4Addr, SocketAddrV4};

use litebox_broker_protocol::socket::CreateSocketRequest;
use spin::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::BrokerProcess;
use crate::fs::FileService;
use crate::object::ObjectEntry;

/// Which listener is the proxy. A diverted connect holds its lock for reading until the provider
/// has queued the connection, and a listen at the interception port holds it for writing until
/// the listener is registered, so that the connection reaches the listener whose mount view was
/// checked. Connects do not wait for each other.
#[derive(Default)]
pub(crate) struct TcpInterception {
    proxy: RwLock<Option<Proxy>>,
}

/// The listener that serves 127.0.0.1 at the interception port. The mount view of the process that
/// listened is the proxy's container, whose connections are never diverted.
struct Proxy {
    listener: Weak<RwLock<ObjectEntry>>,
    view: Weak<dyn FileService>,
}

/// Compares views by their data alone: one object's vtable pointers may differ.
fn view_address(view: *const dyn FileService) -> *const () {
    view.cast()
}

pub(super) struct Diverted<'a> {
    pub(super) proxy: SocketAddrV4,
    _registration: RwLockReadGuard<'a, Option<Proxy>>,
}

pub(super) struct ProxyListen<'a>(RwLockWriteGuard<'a, Option<Proxy>>);

impl TcpInterception {
    pub(super) fn listening(
        &self,
        process: &BrokerProcess,
        local: Option<SocketAddrV4>,
    ) -> Option<ProxyListen<'_>> {
        let local = local?;
        let serves_loopback = *local.ip() == Ipv4Addr::LOCALHOST || local.ip().is_unspecified();
        (serves_loopback && process.core.policy.tcp_interception_port() == Some(local.port()))
            // An upgradeable guard admits no new readers, so the listen waits only for the connects
            // in flight, which spin's write lock alone would let starve it.
            .then(|| ProxyListen(self.proxy.upgradeable_read().upgrade()))
    }

    /// Where `process`'s TCP connection to `destination` goes instead, if diverted.
    pub(super) fn diverted(
        &self,
        process: &BrokerProcess,
        create_request: CreateSocketRequest,
        destination: SocketAddrV4,
    ) -> Option<Diverted<'_>> {
        let port = process.core.policy.tcp_interception_port()?;
        if !super::is_tcp(create_request) || destination.ip().is_loopback() {
            return None;
        }
        let registration = self.proxy.read();
        let proxy = registration.as_ref()?;
        let listener = proxy.listener.upgrade()?;
        let listening = super::read_socket(&listener, |socket| {
            socket.listening
                && socket
                    .local_address
                    .is_some_and(|local| local.port() == port)
        });
        if listening != Ok(true) {
            return None;
        }
        let own = process.file_service().ok()?;
        if view_address(Arc::as_ptr(&own)) == view_address(proxy.view.as_ptr()) {
            return None;
        }
        Some(Diverted {
            proxy: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            _registration: registration,
        })
    }
}

impl ProxyListen<'_> {
    pub(super) fn listened(mut self, process: &BrokerProcess, listener: &Arc<RwLock<ObjectEntry>>) {
        let Ok(view) = process.file_service() else {
            return;
        };
        *self.0 = Some(Proxy {
            listener: Arc::downgrade(listener),
            view: Arc::downgrade(&view),
        });
    }
}
