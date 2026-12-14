// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Trusted registrations for third-party code, without behavioral contracts.

#![no_std]

use spin as _;
use vstd as _;

#[cfg(verus_only)]
pub mod spin;

#[cfg(verus_only)]
#[allow(dead_code)]
mod tests;
