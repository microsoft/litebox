// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A [`Process`] serves an OP-TEE TA's calls: a
//! [`litebox_service_optee::TaProcess`].

use crate::{Dead, MAX_MESSAGE_LEN, Process};
use alloc::vec::Vec;

impl litebox_service_optee::TaProcess for Process {
    const MAX_MESSAGE_LEN: u64 = MAX_MESSAGE_LEN;
    type Dead = Dead;

    fn identity(&self) -> &[u8] {
        Process::identity(self)
    }

    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Dead> {
        Process::call(self, request)
    }

    fn kill(&mut self, reason: &'static str) -> Dead {
        Process::kill(self, reason)
    }
}
