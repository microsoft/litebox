// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Spin synchronization types and exclusive-guard contents.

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

/// Ghost view of a held guard: the protected value.
#[verifier::reject_recursive_types(T)]
pub struct LockGuardView<'a, T: ?Sized> {
    pub value: &'a T,
}

/// Local view trait for foreign guards; `guard@` is a [`LockGuardView`].
pub trait LockGuardSpec<T: ?Sized> {
    spec fn view(&self) -> LockGuardView<'_, T>;
}

impl<'a, T: ?Sized> LockGuardSpec<T> for MutexGuard<'a, T> {
    uninterp spec fn view(&self) -> LockGuardView<'_, T>;
}

pub assume_specification<T, R>[ Mutex::<T, R>::new ](value: T) -> Mutex<T, R>
;

pub assume_specification<T, R>[ Mutex::<T, R>::into_inner ](mutex: Mutex<T, R>) -> T
;

pub assume_specification<'a, T: ?Sized, R: RelaxStrategy>[ Mutex::<T, R>::lock ](
    mutex: &'a Mutex<T, R>,
) -> MutexGuard<'a, T>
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
) -> &'b T
;

pub assume_specification<'a, 'b, T: ?Sized>[ <MutexGuard<'a, T> as DerefMut>::deref_mut ](
    guard: &'b mut MutexGuard<'a, T>,
) -> (value: &'b mut T)
    ensures
        &*value == old(guard)@.value,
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
}

pub assume_specification<'a, 'b, T: ?Sized, R>[ <RwLockWriteGuard<
    'a,
    T,
    R,
> as DerefMut>::deref_mut ](guard: &'b mut RwLockWriteGuard<'a, T, R>) -> (value: &'b mut T)
    ensures
        &*value == old(guard)@.value,
        final(guard)@.value == &*final(value),
;

} // verus!
