// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use ::spin::{Mutex, MutexGuard};
use vstd::prelude::*;

#[verus_spec]
fn constructors<T>(value: T) -> T {
    let mutex = Mutex::new(value);
    mutex.into_inner()
}

#[verus_spec]
fn mutex_methods<T: ?Sized>(
    mutex: &mut Mutex<T>,
) -> (MutexGuard<'_, T>, Option<MutexGuard<'_, T>>) {
    let _ = mutex.get_mut();
    let _locked = mutex.is_locked();

    let mut guard = mutex.lock();
    let _ = &*guard;
    let _ = &mut *guard;

    (guard, mutex.try_lock())
}
