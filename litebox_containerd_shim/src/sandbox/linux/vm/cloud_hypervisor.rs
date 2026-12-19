// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Cloud Hypervisor, with KVM: its own vsock device bridges the guest's vsock sockets to the
//! bridge's socket, and passt, over vhost-user, is its network device, which forwards the
//! published ports. They are `cloud-hypervisor` and `passt` unless `LITEBOX_CLOUD_HYPERVISOR` and
//! `LITEBOX_PASST` name them.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use litebox_broker_core::socket::{GUEST_IPV4_ADDRESS, HOST_GATEWAY_IPV4_ADDRESS};

use super::{GUEST_CID, SHARE_TAG, Vm};
use crate::spec::{Plan, Protocol};
use crate::{Result, error, invalid};

const CLOUD_HYPERVISOR: &str = "cloud-hypervisor";
const PASST: &str = "passt";
/// passt's socket.
const NET_SOCKET: &str = "net";
/// passt's forwarding rules, of both protocols (`MAX_FWD_RULES`); each published port takes one.
pub(super) const MAX_PASST_RULES: usize = 255;
/// passt's default MTU.
const PASST_MTU: u16 = 65520;
/// The guest's MAC address.
const GUEST_MAC: &str = "52:54:00:12:34:56";

/// Fails if Cloud Hypervisor cannot run `plan`: with more published ports than passt forwards, or
/// without KVM.
pub(super) fn check(plan: &Plan) -> Result<()> {
    if plan.publish.len() > MAX_PASST_RULES {
        return Err(invalid(format!(
            "io.litebox.publish.* name {} ports, more than passt's {MAX_PASST_RULES}",
            plan.publish.len()
        )));
    }
    if !Path::new("/dev/kvm").exists() {
        return Err(error(
            crate::ttrpc::Code::FAILED_PRECONDITION,
            "Cloud Hypervisor needs KVM, and there is no /dev/kvm",
        ));
    }
    Ok(())
}

/// Adds passt, the network device of `vm` if it has one, to the guardian's arguments `command`.
/// passt must be able to sandbox itself in a user namespace and to create its socket in the socket
/// directory.
pub(super) fn daemons(command: &mut Command, vm: &Vm) {
    if !vm.network {
        return;
    }
    command
        .arg("run")
        .arg(std::env::var_os("LITEBOX_PASST").unwrap_or_else(|| PASST.into()))
        .args(["--vhost-user", "--foreground", "--quiet", "--socket"])
        .arg(vm.state.device_socket(NET_SOCKET))
        .args(["--ipv4-only", "--address"])
        .arg(GUEST_IPV4_ADDRESS.to_string())
        .args(["--netmask", "24", "--gateway"])
        .arg(HOST_GATEWAY_IPV4_ADDRESS.to_string())
        .arg("--map-host-loopback")
        .arg(HOST_GATEWAY_IPV4_ADDRESS.to_string())
        // The guest's addresses are fixed; 10.0.2.1:53 is the namespace's, whatever the host's
        // resolver.
        .args(["--no-dhcp", "--no-ndp", "--no-ra", "--dns", "none"]);
    for rule in vm.publish {
        let option = match rule.protocol {
            Protocol::Tcp => "-t",
            Protocol::Udp => "-u",
        };
        let (ip, port, guest_port) = (rule.host.ip(), rule.host.port(), rule.guest_port);
        command.arg(option).arg(format!("{ip}/{port}:{guest_port}"));
    }
    command.arg("--");
}

/// Adds Cloud Hypervisor's command for `vm` to the guardian's arguments `command`.
pub(super) fn command(command: &mut Command, vm: &Vm) {
    let mut vsock = OsString::from(format!("cid={GUEST_CID},socket="));
    vsock.push(vm.state.bridge());
    command
        .arg(
            std::env::var_os("LITEBOX_CLOUD_HYPERVISOR").unwrap_or_else(|| CLOUD_HYPERVISOR.into()),
        )
        .arg("--kernel")
        .arg(&vm.kernel)
        .arg("--initramfs")
        .arg(vm.state.payload())
        .arg("--cmdline")
        .arg(super::kernel_command_line())
        .arg("--cpus")
        .arg(format!("boot={}", vm.cpus))
        // vhost-user needs the guest's memory shared with the device daemons.
        .arg("--memory")
        .arg(format!("size={}M,shared=on", vm.memory_mib))
        // The kernel's log on stdout, and the console, the processes' output, on stderr.
        .args(["--serial", "tty", "--console", "file=/proc/self/fd/2"])
        .arg("--vsock")
        .arg(vsock);
    if let Some(socket) = &vm.share {
        let mut fs = OsString::from(format!("tag={SHARE_TAG},socket="));
        fs.push(socket);
        command.arg("--fs").arg(fs);
    }
    if vm.network {
        // passt drops IPv4 fragments: at its MTU, only UDP datagrams over 65,492 bytes are.
        let mut net = OsString::from(format!(
            "vhost_user=true,mac={GUEST_MAC},mtu={PASST_MTU},socket="
        ));
        net.push(vm.state.device_socket(NET_SOCKET));
        command.arg("--net").arg(net);
    }
}
