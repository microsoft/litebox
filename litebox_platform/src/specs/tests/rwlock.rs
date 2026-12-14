// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::sync::{RawSyncPrimitivesProvider, RwLock};
use vstd::prelude::*;

use super::super::{GuardSpec, HeldLocks, LockSpec};

#[verus_spec]
fn new_establishes_inv<Platform: RawSyncPrimitivesProvider>() {
    proof_with!(Ghost(|value: &u32| *value < 20) => Tracked(level));
    let rwlock = RwLock::<Platform, u32>::new(5);
    proof! {
        level.resolve(1);
        assert(rwlock.inv()(&17u32) && rwlock.level() == 1);
    }
}

#[verus_spec(
    with Tracked(held): Tracked<&mut HeldLocks>,
    requires
        forall|value: &u32| #[trigger] rwlock.inv()(value) <==> *value < 20,
        old(held).can_acquire(rwlock.level()),
    ensures
        final(held)@ == old(held)@,
)]
fn read_preserves_inv<Platform: RawSyncPrimitivesProvider>(rwlock: &RwLock<Platform, u32>) {
    proof_with!(Tracked(held));
    let guard = rwlock.read();
    let value = *guard;
    proof! {assert(value < 20);}

    verus_exec_expr!(guard.explicit_drop(Tracked(held)));
}

#[verus_spec(
    with Tracked(held): Tracked<&mut HeldLocks>,
    requires
        forall|value: &u32| #[trigger] rwlock.inv()(value) <==> *value < 20,
        old(held).can_acquire(rwlock.level()),
    ensures
        final(held)@ == old(held)@,
)]
fn write_preserves_inv<Platform: RawSyncPrimitivesProvider>(rwlock: &RwLock<Platform, u32>) {
    proof_with!(Tracked(held));
    let mut guard = rwlock.write();
    let value = *guard;
    proof! {assert(value < 20);}

    *guard = 17;
    verus_exec_expr!(guard.explicit_drop(Tracked(held)));
}
