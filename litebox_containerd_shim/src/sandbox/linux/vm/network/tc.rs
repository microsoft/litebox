// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Redirect frames between the pod interface and the VM's TAP by interface index.

use std::io;

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::tc::{
    TcAction, TcActionAttribute, TcActionMirrorOption, TcActionOption, TcActionType, TcAttribute,
    TcFilterMatchAllOption, TcHandle, TcMessage, TcMirror, TcMirrorActionType, TcOption,
};
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_ROUTE};
use rustix::net::sockopt::{Timeout, set_socket_timeout};

use super::{COMMAND_TIMEOUT, TapIndex};

/// The socket stays in the pod namespace even after the setup thread exits.
pub(super) struct Redirect {
    socket: Socket,
    pod: u32,
}

impl Redirect {
    pub(super) fn new(pod: u32, TapIndex(tap): TapIndex) -> io::Result<Self> {
        let socket = Socket::new(NETLINK_ROUTE)?;
        set_socket_timeout(&socket, Timeout::Send, Some(COMMAND_TIMEOUT))?;
        set_socket_timeout(&socket, Timeout::Recv, Some(COMMAND_TIMEOUT))?;
        socket.connect(&SocketAddr::new(0, 0))?;

        // Closing the TAP removes its qdisc. Only take ownership of the pod's ingress
        // after exclusive creation succeeds: never replace a CNI plugin's rules.
        add_ingress(&socket, tap)?;
        redirect(&socket, tap, pod)?;
        add_ingress(&socket, pod)?;
        let guard = Self { socket, pod };
        redirect(&guard.socket, pod, tap)?;
        Ok(guard)
    }
}

impl Drop for Redirect {
    fn drop(&mut self) {
        // CNI owns the interface and may already have removed it. A cleanup failure must
        // not prevent containerd from proceeding to CNI DEL.
        let delete = RouteNetlinkMessage::DelQueueDiscipline(ingress(self.pod));
        if let Err(error) = request(&self.socket, delete, 0)
            && !matches!(error.raw_os_error(), Some(libc::ENODEV | libc::ENOENT))
        {
            log::warn!("cannot remove the pod network redirect: {error}");
        }
    }
}

fn request(socket: &Socket, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
    let mut request = NetlinkMessage::from(message);
    request.header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    socket.send(&bytes, 0)?;
    let (bytes, sender) = socket.recv_from_full()?;
    if sender.port_number() != 0 {
        return Err(io::Error::other("unexpected rtnetlink sender"));
    }
    let response =
        NetlinkMessage::<RouteNetlinkMessage>::deserialize(&bytes).map_err(io::Error::other)?;
    match response.payload {
        NetlinkPayload::Error(ack) if ack.code.is_none() => Ok(()),
        NetlinkPayload::Error(error) => Err(error.to_io()),
        _ => Err(io::Error::other("unexpected rtnetlink acknowledgment")),
    }
}

fn ingress(index: u32) -> TcMessage {
    let mut message = TcMessage::with_index(index.cast_signed());
    message.header.parent = TcHandle::INGRESS;
    message.header.handle = TcHandle::from(0xffff_0000);
    message.attributes.push(TcAttribute::Kind("ingress".into()));
    message
}

fn add_ingress(socket: &Socket, index: u32) -> io::Result<()> {
    request(
        socket,
        RouteNetlinkMessage::NewQueueDiscipline(ingress(index)),
        NLM_F_CREATE | NLM_F_EXCL,
    )
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot add ingress qdisc on interface {index}: {error}"),
        )
    })
}

/// `matchall action mirred egress redirect`.
fn redirect(socket: &Socket, source: u32, destination: u32) -> io::Result<()> {
    let mut filter = TcMessage::with_index(source.cast_signed());
    filter.header.parent = TcHandle {
        major: u16::MAX,
        minor: TcHandle::MIN_INGRESS,
    };
    let protocol = u16::try_from(libc::ETH_P_ALL).expect("16-bit protocol");
    filter.header.info = u32::from(protocol.to_be());
    let mut mirror = TcMirror::default();
    mirror.generic.action = TcActionType::Stolen;
    mirror.eaction = TcMirrorActionType::EgressRedir;
    mirror.ifindex = destination;
    let mut action = TcAction::default();
    action
        .attributes
        .push(TcActionAttribute::Kind("mirred".into()));
    action
        .attributes
        .push(TcActionAttribute::Options(vec![TcActionOption::Mirror(
            TcActionMirrorOption::Parms(mirror),
        )]));
    filter.attributes.push(TcAttribute::Kind("matchall".into()));
    filter
        .attributes
        .push(TcAttribute::Options(vec![TcOption::MatchAll(
            TcFilterMatchAllOption::Action(vec![action]),
        )]));
    request(
        socket,
        RouteNetlinkMessage::NewTrafficFilter(filter),
        NLM_F_CREATE | NLM_F_EXCL,
    )
}
