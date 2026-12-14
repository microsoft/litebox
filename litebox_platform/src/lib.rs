// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Shared platform capabilities and portable primitives used by LiteBox cores.

#![no_std]
#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

extern crate alloc;

use vlitebox_unverified as _;

#[cfg(test)]
extern crate std;

pub mod buffer;
pub mod peer_memory;
#[cfg(verus_only)]
pub mod specs;
pub mod sync;
pub mod time;
