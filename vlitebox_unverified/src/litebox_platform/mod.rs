// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Assumed contracts for portable synchronization primitives.

mod lock_s;
mod mutex_s;
mod rwlock_s;

pub use lock_s::{GuardSpec, HeldLocks, LockInv, LockSpec};
pub use mutex_s::register_mutex_specs;
pub use rwlock_s::register_rwlock_specs;
