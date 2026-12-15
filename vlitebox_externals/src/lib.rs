// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Trusted external type registrations and behavioral specifications.

#![no_std]
#![cfg_attr(verus_only, verus::trusted)]
#![cfg_attr(verus_only, feature(allocator_ext))]

// Only Verus builds use the dependencies; outside them, the crate is empty.
#[cfg(not(verus_only))]
use {hashbrown as _, litebox_broker_protocol as _, spin as _, vstd as _};

#[cfg(verus_only)]
extern crate alloc as alloc_crate;

#[cfg(verus_only)]
pub mod alloc_s;
#[cfg(verus_only)]
pub mod hashbrown_s;
#[cfg(verus_only)]
pub mod spin_s;
