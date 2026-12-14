// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Trusted specifications for the portable synchronization primitives.

mod mutex_s;
mod rwlock_s;

pub use vlitebox_unverified::litebox_platform::{GuardSpec, HeldLocks, LockInv, LockSpec};

#[allow(dead_code)]
mod tests;
