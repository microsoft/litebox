// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Test-only endpoint: exit with a recognizable status after receiving work,
//! before replying. Never installed in the system driver bundle.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use litebox_platform_vm_userland::{DriverMailbox, kcall};

litebox_platform_vm_userland::entry!(driver serve);

fn serve(mailbox: DriverMailbox) -> ! {
    mailbox.serve(|_, len| {
        assert_ne!(len, 0);
        kcall::exit(73)
    })
}
