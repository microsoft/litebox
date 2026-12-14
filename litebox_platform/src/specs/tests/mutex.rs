// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::sync::{Mutex, RawSyncPrimitivesProvider};
use vstd::prelude::*;

use super::super::{GuardSpec, HeldLocks, LockSpec};

#[verus_spec]
fn new_establishes_inv<Platform: RawSyncPrimitivesProvider>() {
    proof_with!(Ghost(|value: &u32| *value < 20) => Tracked(level));
    let mutex = Mutex::<Platform, u32>::new(5);
    proof! {
        level.resolve(1);
        assert(mutex.inv()(&17u32) && mutex.level() == 1);
    }
}

#[verus_spec]
fn new_orders_levels<Platform: RawSyncPrimitivesProvider>() {
    proof_with!(Ghost(|value: &u32| true) => Tracked(first_level));
    let first = Mutex::<Platform, u32>::new(5);

    proof_with!(Ghost(|value: &u32| true) => Tracked(second_level));
    let second = Mutex::<Platform, u32>::new(7);

    proof! {
        second_level.resolve_dependent(&first_level, |level: int| level + 1);
        assert(first.level() < second.level());
    }
}

#[verus_spec(
    with Tracked(held): Tracked<&mut HeldLocks>,
    requires
        forall|value: &u32| #[trigger] mutex.inv()(value) <==> *value < 20,
        old(held).can_acquire(mutex.level()),
    ensures
        final(held)@ == old(held)@,
)]
fn lock_preserves_inv<Platform: RawSyncPrimitivesProvider>(mutex: &Mutex<Platform, u32>) {
    proof_with!(Tracked(held));
    let mut guard = mutex.lock();
    let value = *guard;
    proof! {assert(value < 20);}

    *guard = 17;
    verus_exec_expr!(guard.explicit_drop(Tracked(held)));
}

#[verus_spec(
    with Tracked(held): Tracked<&mut HeldLocks>,
    requires
        first.level() < second.level(),
        old(held).can_acquire(first.level()),
    ensures
        final(held)@ == old(held)@,
)]
fn lock_in_level_order<Platform: RawSyncPrimitivesProvider>(
    first: &Mutex<Platform, u32>,
    second: &Mutex<Platform, u32>,
) {
    proof_with!(Tracked(held));
    let first_guard = first.lock();

    proof_with!(Tracked(held));
    let second_guard = second.lock();

    verus_exec_expr!(second_guard.explicit_drop(Tracked(held)));

    verus_exec_expr!(first_guard.explicit_drop(Tracked(held)));
}
