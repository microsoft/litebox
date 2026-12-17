// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Port 0, without MULTIPORT. Drive RX delivery, recycling and TX batching
//! from slot metadata alone. No DMA addresses or terminal bytes are mapped.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use litebox_common_vm_abi::virtio_console::{Commands, Grant};
use litebox_platform_vm_userland::DriverMailbox;

litebox_platform_vm_userland::entry!(driver serve);

fn schedule(grant: &Grant) -> Commands {
    let mut deliver = 0;
    let mut refill = grant.free;
    for (i, &length) in grant.rx[..usize::from(grant.completed)].iter().enumerate() {
        if length == 0 {
            refill += 1;
        } else {
            deliver |= 1 << i;
        }
    }
    // Never wait for more bytes. Limit the output burst when input needs
    // publishing; otherwise drain up to one full queue per notification.
    let budget = if deliver == 0 { 128 } else { 16 };
    Commands {
        deliver,
        refill,
        transmit: grant.staged.min(budget),
    }
}

fn serve(mailbox: DriverMailbox) -> ! {
    mailbox.serve(|window, len| {
        let grant = Grant::decode(&window[..len]).expect("console grant");
        let answer = schedule(&grant).encode().expect("console commands");
        window[..answer.len()].copy_from_slice(&answer);
        answer.len()
    })
}
