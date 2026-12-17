// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Decode FUSE reply metadata for one share. The only channel is the message window;
//! the driver has no broker session, DMA access or file-content buffers.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use litebox_broker_core::fs::fuse::codec;
use litebox_common_vm_abi::envelope::{Layout, PartKind, Protocol};
use litebox_platform_vm_userland::DriverMailbox;

litebox_platform_vm_userland::entry!(driver serve);

fn serve(mailbox: DriverMailbox) -> ! {
    mailbox.serve(|window, len| {
        let snapshot = Protocol::VIRTIO_FS
            .single_payload(&window[..len])
            .expect("FUSE snapshot");
        let answer = codec::process(snapshot);
        let layout = Layout::new(
            Protocol::VIRTIO_FS,
            &[(PartKind::PAYLOAD, answer.len() as u64)],
        )
        .expect("one FUSE projection");
        layout.write_table(window).expect("projection fits");
        window[layout.parts()[0].range()].copy_from_slice(&answer);
        usize::try_from(layout.message_len()).expect("projection fits")
    })
}
