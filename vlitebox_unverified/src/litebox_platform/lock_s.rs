// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Lock specs guaranteeing no double locking or deadlock, and that each lock's invariant holds.
//! How: locks are acquired in strictly increasing level order, tracked by `HeldLocks`, and
//! guards must restore the invariant before `explicit_drop` releases them.
//! Note: verified code must call `explicit_drop` where unverified code would let guards drop
//! implicitly, so the two may differ slightly in when locks are released.
//! TODO(ziqiao): remove this gap once Verus supports `Drop`.

use vstd::prelude::*;

verus! {

/// Invariant on the value protected by a lock.
pub type LockInv<'a, T> = spec_fn(&'a T) -> bool;

/// Assumes a per-thread state for lock tracking: held locks as a map from
/// level to lock id; unforgeable and thread-bound.
pub tracked struct HeldLocks {
    ghost locks: Map<int, int>,
}

impl !Send for HeldLocks {

}

impl !Sync for HeldLocks {

}

impl View for HeldLocks {
    type V = Map<int, int>;

    closed spec fn view(&self) -> Map<int, int> {
        self.locks
    }
}

impl HeldLocks {
    pub open spec fn holds(self, level: int, id: int) -> bool {
        self@.contains_key(level) && self@[level] == id
    }

    pub open spec fn can_acquire(self, level: int) -> bool {
        forall|held_level: int| #[trigger] self@.contains_key(held_level) ==> held_level < level
    }
}

/// Specification of a lock protecting a `T` with an invariant.
pub trait LockSpec<T: ?Sized> {
    spec fn inv(&self) -> spec_fn(&T) -> bool;

    spec fn id(&self) -> int;

    /// The lock level, prophesied at creation and resolved by its owner.
    #[verifier::prophetic]
    spec fn level(&self) -> int;
}

/// Specification of a held lock guard: the lock it holds and its current value.
pub trait GuardSpec<T: ?Sized> {
    type Lock: LockSpec<T> + ?Sized;

    spec fn lock(&self) -> &Self::Lock;

    spec fn value(&self) -> &T;

    open spec fn acquire_ensures(&self, lock: &Self::Lock) -> bool {
        &&& self.lock() == lock
        &&& lock.inv()(self.value())
    }

    open spec fn explicit_drop_requires(&self) -> bool {
        self.lock().inv()(self.value())
    }

    /// Releases the guard once its invariant holds, updating the held-lock state.
    /// This replaces the implicit Drop until Verus supports Drop.
    #[verifier::external_body]
    fn explicit_drop(self, Tracked(held): Tracked<&mut HeldLocks>) where Self: Sized
        requires
            self.explicit_drop_requires(),
            old(held).holds(self.lock().level(), self.lock().id()),
        ensures
            final(held)@ == old(held)@.remove(self.lock().level()),
    {
    }

    open spec fn deref_ensures(&self, value: &T) -> bool {
        value == self.value()
    }

    open spec fn deref_mut_ensures(&self, final_guard: &Self, value: &T, final_value: &T) -> bool {
        &&& value == self.value()
        &&& final_guard.value() == final_value
        &&& final_guard.lock() == self.lock()
    }
}

} // verus!
