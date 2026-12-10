// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Test client for OP-TEE as the VM kernel serves it
//! (`litebox_shim_vm_kernel::optee::smc`), for kernels that test it: the
//! VM-kernel runner under QEMU, and the LVBS runner's QEMU test build.
//!
//! - [`driver`]: a stand-in for the normal world's OP-TEE driver (Linux's,
//!   with tee-supplicant), which makes TA requests OP-TEE messages and SMCs.
//! - [`script`]: a client that runs a scenario's commands (`cmds.json`)
//!   against a [`Tee`], and checks their results.

#![no_std]

extern crate alloc;

pub mod driver;
pub mod script;

use litebox_common_optee::TeeUuid;
use litebox_shim_vm_kernel::optee::{Completion, Invocation};

/// OP-TEE as a client sees it.
pub trait Tee {
    /// `ta` is [`litebox_shim_vm_kernel::optee::EntryFunc::OpenSession`]'s
    /// target.
    fn call(&mut self, ta: &TeeUuid, invocation: Invocation) -> Completion;

    /// Live TA instances, for scenarios that check them.
    fn instance_count(&self) -> usize;
}
