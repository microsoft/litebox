// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A single scheduler turn handles both receive completions and socket work.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use litebox_platform_vm_userland::DriverMailbox;
use litebox_runner_virtio_on_vm_userland::network::Engine;

litebox_platform_vm_userland::entry!(driver serve);

fn serve(mailbox: DriverMailbox) -> ! {
    let mut engine = None;
    mailbox.serve(|window, len| {
        let response = Engine::exchange(&mut engine, &window[..len]).expect("network commands");
        window[..response.len()].copy_from_slice(&response);
        response.len()
    })
}
