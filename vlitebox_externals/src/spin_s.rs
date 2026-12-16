// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Spin synchronization types and exclusive-guard contents.

use crate::alloc_crate::vec::Vec;
use ::spin::mutex::{Mutex, MutexGuard};
use ::spin::once::Once;
use ::spin::rwlock::{RwLock, RwLockWriteGuard};
use ::spin::{RelaxStrategy, Spin};
use core::ops::{Deref, DerefMut};
use vstd::prelude::*;

verus! {

#[verifier::external_trait_specification]
pub trait ExRelaxStrategy {
    type ExternalTraitSpecificationFor: RelaxStrategy;
}

#[verifier::external_type_specification]
pub struct ExSpin(Spin);

#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::accept_recursive_types(T)]
#[verifier::reject_recursive_types(R)]
pub struct ExMutex<T: ?Sized, R>(Mutex<T, R>);

#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::accept_recursive_types(T)]
pub struct ExMutexGuard<'a, T: ?Sized + 'a>(MutexGuard<'a, T>);

/// Ghost view of a lock: the invariant its protected value keeps, if set.
#[verifier::reject_recursive_types(T)]
pub struct LockView<'a, T: ?Sized> {
    pub inv: Option<spec_fn(&'a T) -> bool>,
}

/// Ghost view of a held guard: its lock's view and the protected value.
#[verifier::reject_recursive_types(T)]
pub struct LockGuardView<'a, T: ?Sized> {
    pub lock: LockView<'a, T>,
    pub value: &'a T,
}

/// Local view trait for foreign locks; `lock@` is a [`LockView`].
pub trait LockSpec<T: ?Sized> {
    spec fn view(&self) -> LockView<'_, T>;

    proof fn set_inv(tracked &mut self, inv: spec_fn(&T) -> bool)
        requires
            old(self)@.inv is None,
        ensures
            final(self)@.inv == Some(inv),
    ;
}

/// Local view trait for foreign guards; `guard@` is a [`LockGuardView`].
pub trait LockGuardSpec<T: ?Sized> {
    spec fn view(&self) -> LockGuardView<'_, T>;

    proof fn tracked_borrow_value(tracked &self) -> (tracked value: &T)
        ensures
            value == self@.value,
    ;
}

pub open spec fn satisfies_inv<T: ?Sized>(inv: Option<spec_fn(&T) -> bool>, value: &T) -> bool {
    match inv {
        Some(inv) => inv(value),
        None => true,
    }
}

pub trait ExplicitDrop: Sized {
    spec fn explicit_drop_requires(&self) -> bool;

    fn explicit_drop(self)
        requires
            self.explicit_drop_requires(),
    ;
}

impl<T: ExplicitDrop> ExplicitDrop for Vec<T> {
    open spec fn explicit_drop_requires(&self) -> bool {
        forall|i: int| 0 <= i < self.len() ==> #[trigger] self@[i].explicit_drop_requires()
    }

    #[verifier::external_body]
    fn explicit_drop(self) {
    }
}

impl<'a, T: ?Sized> LockGuardSpec<T> for MutexGuard<'a, T> {
    uninterp spec fn view(&self) -> LockGuardView<'_, T>;

    #[verifier::external_body]
    proof fn tracked_borrow_value(tracked &self) -> (tracked value: &T) {
        unimplemented!()
    }
}

impl<'a, T: ?Sized> ExplicitDrop for MutexGuard<'a, T> {
    open spec fn explicit_drop_requires(&self) -> bool {
        satisfies_inv(self@.lock.inv, self@.value)
    }

    #[verifier::external_body]
    fn explicit_drop(self) {
    }
}

pub assume_specification<T, R>[ Mutex::<T, R>::new ](value: T) -> (mutex: Mutex<T, R>)
    ensures
        mutex@.inv is None,
;

pub assume_specification<T, R>[ Mutex::<T, R>::into_inner ](mutex: Mutex<T, R>) -> T
;

impl<T: ?Sized, R> LockSpec<T> for Mutex<T, R> {
    uninterp spec fn view(&self) -> LockView<'_, T>;

    #[verifier::external_body]
    proof fn set_inv(tracked &mut self, inv: spec_fn(&T) -> bool) {
    }
}

pub assume_specification<'a, T: ?Sized, R: RelaxStrategy>[ Mutex::<T, R>::lock ](
    mutex: &'a Mutex<T, R>,
) -> (guard: MutexGuard<'a, T>)
    ensures
        guard@.lock == mutex@,
        satisfies_inv(mutex@.inv, guard@.value),
;

pub assume_specification<T: ?Sized, R>[ Mutex::<T, R>::is_locked ](mutex: &Mutex<T, R>) -> bool
;

pub assume_specification<'a, T: ?Sized, R>[ Mutex::<T, R>::try_lock ](
    mutex: &'a Mutex<T, R>,
) -> Option<MutexGuard<'a, T>>
;

pub assume_specification<'a, T: ?Sized, R>[ Mutex::<T, R>::get_mut ](
    mutex: &'a mut Mutex<T, R>,
) -> &'a mut T
;

pub assume_specification<'a, 'b, T: ?Sized>[ <MutexGuard<'a, T> as Deref>::deref ](
    guard: &'b MutexGuard<'a, T>,
) -> (value: &'b T)
    ensures
        value == guard@.value,
;

pub assume_specification<'a, 'b, T: ?Sized>[ <MutexGuard<'a, T> as DerefMut>::deref_mut ](
    guard: &'b mut MutexGuard<'a, T>,
) -> (value: &'b mut T)
    ensures
        &*value == old(guard)@.value,
        final(guard)@.lock == old(guard)@.lock,
        final(guard)@.value == &*final(value),
;

#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::accept_recursive_types(T)]
#[verifier::reject_recursive_types(R)]
pub struct ExOnce<T, R>(Once<T, R>);

#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::accept_recursive_types(T)]
#[verifier::reject_recursive_types(R)]
pub struct ExRwLock<T: ?Sized, R>(RwLock<T, R>);

#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::accept_recursive_types(T)]
#[verifier::reject_recursive_types(R)]
pub struct ExRwLockWriteGuard<'a, T: ?Sized + 'a, R>(RwLockWriteGuard<'a, T, R>);

impl<'a, T: ?Sized, R> LockGuardSpec<T> for RwLockWriteGuard<'a, T, R> {
    uninterp spec fn view(&self) -> LockGuardView<'_, T>;

    #[verifier::external_body]
    proof fn tracked_borrow_value(tracked &self) -> (tracked value: &T) {
        unimplemented!()
    }
}

impl<'a, T: ?Sized, R> ExplicitDrop for RwLockWriteGuard<'a, T, R> {
    open spec fn explicit_drop_requires(&self) -> bool {
        satisfies_inv(self@.lock.inv, self@.value)
    }

    #[verifier::external_body]
    fn explicit_drop(self) {
    }
}

pub assume_specification<T, R>[ RwLock::<T, R>::new ](value: T) -> (lock: RwLock<T, R>)
    ensures
        lock@.inv is None,
;

impl<T: ?Sized, R> LockSpec<T> for RwLock<T, R> {
    uninterp spec fn view(&self) -> LockView<'_, T>;

    #[verifier::external_body]
    proof fn set_inv(tracked &mut self, inv: spec_fn(&T) -> bool) {
    }
}

pub assume_specification<'a, T: ?Sized, R: RelaxStrategy>[ RwLock::<T, R>::write ](
    lock: &'a RwLock<T, R>,
) -> (guard: RwLockWriteGuard<'a, T, R>)
    ensures
        guard@.lock == lock@,
        satisfies_inv(lock@.inv, guard@.value),
;

pub assume_specification<'a, 'b, T: ?Sized, R>[ <RwLockWriteGuard<'a, T, R> as Deref>::deref ](
    guard: &'b RwLockWriteGuard<'a, T, R>,
) -> (value: &'b T)
    ensures
        value == guard@.value,
;

pub assume_specification<'a, 'b, T: ?Sized, R>[ <RwLockWriteGuard<
    'a,
    T,
    R,
> as DerefMut>::deref_mut ](guard: &'b mut RwLockWriteGuard<'a, T, R>) -> (value: &'b mut T)
    ensures
        &*value == old(guard)@.value,
        final(guard)@.lock == old(guard)@.lock,
        final(guard)@.value == &*final(value),
;

} // verus!
