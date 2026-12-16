// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker core's view: [`SmoltcpSocketProvider`] creates [`SmoltcpSocket`]s, handles to
//! the stack's sockets by ID. Every operation runs the stack afterwards
//! (see `Shared::run`), so what it queued is sent at once.

use alloc::sync::Arc;
use core::net::SocketAddrV4;
use core::sync::atomic::{AtomicU32, Ordering};
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::{
    AcceptedPlatformSocket, GuestSourceLease, PlatformConnectError, PlatformDatagramReceive,
    PlatformSocket, PlatformSocketStatus, PlatformStreamReceive, SocketBindRequest,
    SocketEgressVerdict, SocketProvider,
};
use litebox_broker_core::{BrokerError, ProcessKey, Result as BrokerResult};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{
    AddressFamily, CreateSocketRequest, IpProtocol, ReceiveFlags, ReceiveFromFlags, SendFlags,
    ShutdownMode, SocketConnectionStatus, SocketError, SocketOptionName, SocketOptionValue,
    SocketOutcome, SocketType,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use super::tcp::Tcp;
use super::udp::Udp;
use super::{Entry, Kind, Shared, SmoltcpSocketProvider, Sockets, Stack};

impl SocketProvider for SmoltcpSocketProvider {
    fn create(
        &self,
        process_key: ProcessKey,
        request: CreateSocketRequest,
        readiness: ReadinessRegistration,
    ) -> BrokerResult<Arc<dyn PlatformSocket>> {
        let (kind, initial) = match (
            request.address_family,
            request.socket_type,
            request.protocol,
        ) {
            (AddressFamily::Ipv4, SocketType::Stream, IpProtocol::Tcp) => {
                (Kind::Tcp(Tcp::new()), ReadinessFlags::default())
            }
            (AddressFamily::Ipv4, SocketType::Datagram, IpProtocol::Udp) => {
                (Kind::Udp(Udp::new()), ReadinessFlags::WRITE)
            }
            _ => return Err(BrokerError::UnsupportedOperation),
        };
        let (id, snapshot) = self.0.run(|stack| {
            // As on the userland broker: guest connections not yet accepted
            // count too (see `Stack::socket_counts`).
            let (process_sockets, sockets) = stack.socket_counts(process_key);
            if process_sockets >= stack.max_sockets_per_process || sockets >= stack.max_sockets {
                return Err(BrokerError::ResourceExhausted);
            }
            Ok(stack.insert(Entry::new(process_key, readiness, kind), initial))
        })?;
        Ok(Arc::new(SmoltcpSocket {
            id,
            shared: self.0.clone(),
            snapshot,
        }))
    }

    /// Charges nothing more to the process: what it left queued at others'
    /// sockets stays, as on Linux (unlike the userland broker, which
    /// discards its unaccepted guest connections); its sockets are retired
    /// already. See `Stack::close_process`.
    fn close_process(&self, process_key: ProcessKey) {
        self.0.run(|stack| stack.close_process(process_key));
    }
}

struct SmoltcpSocket {
    id: u64,
    shared: Arc<Shared>,
    snapshot: Arc<AtomicU32>,
}

impl Stack {
    /// The socket's state and the smoltcp sockets; a retired socket is gone.
    fn parts(&mut self, id: u64) -> BrokerResult<(&mut Kind, &mut Sockets)> {
        let entry = self.entries.get_mut(&id).ok_or(BrokerError::Internal)?;
        Ok((&mut entry.kind, &mut self.sockets))
    }
}

impl SmoltcpSocket {
    fn run<R>(&self, f: impl FnOnce(&mut Stack) -> R) -> R {
        self.shared.run(f)
    }

    fn with<R>(
        &self,
        tcp: impl FnOnce(&mut Tcp, &mut Sockets) -> BrokerResult<R>,
        udp: impl FnOnce(&mut Udp, &mut Sockets) -> BrokerResult<R>,
    ) -> BrokerResult<R> {
        self.run(|stack| match stack.parts(self.id)? {
            (Kind::Tcp(socket), sockets) => tcp(socket, sockets),
            (Kind::Udp(socket), sockets) => udp(socket, sockets),
        })
    }
}

fn invalid<T>() -> SocketOutcome<T> {
    SocketOutcome::Failed(SocketError::InvalidArgument)
}

impl PlatformSocket for SmoltcpSocket {
    fn bind(&self, request: SocketBindRequest) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        // This provider addresses sockets in isolation.
        let SocketBindRequest::Isolated(binding) = request else {
            return Err(BrokerError::Internal);
        };
        self.run(|stack| match stack.parts(self.id)?.0 {
            Kind::Tcp(tcp) => Ok(tcp.bind(binding)),
            Kind::Udp(_) => stack.bind_udp(self.id, binding),
        })
    }

    fn listen(&self, backlog: u32) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        self.with(|tcp, _| tcp.listen(backlog), |_, _| Ok(invalid()))
    }

    fn accept(
        &self,
        readiness: ReadinessRegistration,
    ) -> BrokerResult<SocketOutcome<AcceptedPlatformSocket>> {
        let accepted = self.run(|stack| stack.accept_tcp(self.id, readiness))?;
        Ok(match accepted {
            SocketOutcome::Completed(accepted) => {
                SocketOutcome::Completed(AcceptedPlatformSocket {
                    socket: Arc::new(SmoltcpSocket {
                        id: accepted.id,
                        shared: self.shared.clone(),
                        snapshot: accepted.snapshot,
                    }),
                    local_address: accepted.local_address,
                    guest_source_lease: accepted.guest_source_lease,
                    original_destination: None,
                })
            }
            SocketOutcome::Failed(error) => SocketOutcome::Failed(error),
        })
    }

    fn connect(
        &self,
        address: SocketAddrV4,
        guest_source_lease: Option<GuestSourceLease>,
        _egress: SocketEgressVerdict,
        // TODO: pick the source for it and keep it with the connection, should the VM kernel's
        // broker intercept connections; it never sets the interception port.
        _original_destination: Option<SocketAddrV4>,
    ) -> Result<SocketConnectionStatus, PlatformConnectError> {
        self.run(|stack| {
            let unchanged = PlatformConnectError::PeerUnchanged(BrokerError::Internal);
            if let Kind::Udp(_) = stack.parts(self.id).map_err(|_| unchanged)?.0 {
                return stack.connect_udp(self.id, address);
            }
            stack.connect_tcp(self.id, address, guest_source_lease)
        })
    }

    fn send(
        &self,
        data: &dyn WriteBuffer,
        _flags: SendFlags,
    ) -> BrokerResult<SocketOutcome<usize>> {
        self.with(|tcp, sockets| tcp.send(sockets, data), |_, _| Ok(invalid()))
    }

    fn send_to(
        &self,
        data: &dyn WriteBuffer,
        _flags: SendFlags,
        destination: Option<SocketAddrV4>,
        egress: SocketEgressVerdict,
    ) -> BrokerResult<SocketOutcome<usize>> {
        // The stack keeps no senders to reply to, so it serves no destination that policy denies.
        if egress == SocketEgressVerdict::ServedOnly {
            return Ok(SocketOutcome::Failed(SocketError::PolicyDenied));
        }
        self.run(|stack| match stack.parts(self.id)?.0 {
            Kind::Tcp(_) => Ok(invalid()),
            Kind::Udp(_) => stack.send_udp(self.id, data, destination),
        })
    }

    fn receive(
        &self,
        reader: ObjectHandle,
        output: &mut dyn ReadBuffer,
        flags: ReceiveFlags,
        peek_offset: u32,
        peek_length: u32,
    ) -> BrokerResult<SocketOutcome<PlatformStreamReceive>> {
        self.with(
            |tcp, sockets| tcp.receive(sockets, reader, output, flags, peek_offset, peek_length),
            |_, _| Ok(invalid()),
        )
    }

    fn receive_from(
        &self,
        output: &mut dyn ReadBuffer,
        flags: ReceiveFromFlags,
    ) -> BrokerResult<SocketOutcome<PlatformDatagramReceive>> {
        self.with(
            |_, _| Ok(invalid()),
            |udp, sockets| udp.receive_from(sockets, output, flags),
        )
    }

    fn shutdown(&self, mode: ShutdownMode) -> BrokerResult<SocketOutcome<()>> {
        self.run(|stack| {
            if let (Kind::Udp(udp), sockets) = stack.parts(self.id)? {
                return Ok(udp.shutdown(sockets, mode));
            }
            stack.shutdown_tcp(self.id, mode)
        })
    }

    fn set_transport_option(&self, value: SocketOptionValue) -> BrokerResult<()> {
        self.with(
            |tcp, sockets| tcp.set_option(sockets, value),
            |_, _| Err(BrokerError::UnsupportedOperation),
        )
    }

    fn get_transport_option(&self, name: SocketOptionName) -> BrokerResult<SocketOptionValue> {
        self.with(
            |tcp, _| tcp.option(name),
            |_, _| Err(BrokerError::UnsupportedOperation),
        )
    }

    fn status(&self) -> BrokerResult<PlatformSocketStatus> {
        self.with(|tcp, _| Ok(tcp.status()), |udp, _| Ok(udp.status()))
    }

    fn retire(&self) {
        self.run(|stack| stack.retire(self.id));
    }

    fn readiness(&self) -> ReadinessFlags {
        ReadinessFlags(self.snapshot.load(Ordering::Relaxed))
    }
}
