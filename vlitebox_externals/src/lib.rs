// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Trusted external type registrations and behavioral specifications.

#![no_std]
#![cfg(verus_only)]
#![verus::trusted]
#![feature(allocator_ext)]

extern crate alloc as alloc_crate;

pub mod alloc_s;
pub mod hashbrown_s;
pub mod spin_s;
