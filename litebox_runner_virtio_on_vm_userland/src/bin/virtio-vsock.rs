// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Isolated stream state machine. Only the device-independent metadata
//! processor from the HAL is used here, never the PCI or DMA interfaces.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use litebox_common_vm_abi::envelope::{Envelope, Protocol};
use litebox_hal::virtio::vsock::mediated::{Batch, Driver};
use litebox_platform_vm_userland::DriverMailbox;

litebox_platform_vm_userland::entry!(driver serve);

fn serve(mailbox: DriverMailbox) -> ! {
    let mut driver = Driver::default();
    mailbox.serve(|window, len| {
        let envelope = Envelope::parse(&window[..len]).expect("vsock envelope");
        assert_eq!(envelope.protocol(), Protocol::VIRTIO_VSOCK);
        let range = envelope.payload_part().range();
        let mut batch = Batch::decode(envelope.payload()).expect("vsock grant");
        driver.process(&mut batch);
        window[range].copy_from_slice(batch.bytes());
        len
    })
}
