// Copyright (c) The Rust Project Contributors & Microsoft Corporation.
// Licensed under the MIT license.
// See ./mod.rs for more details for modifications from the original Rust source for this file.

//! Mutual exclusion

use core::cell::UnsafeCell;
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

#[cfg(verus_only)]
use crate::specs::{GuardSpec, HeldLocks, LockInv, LockSpec};
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::proph::ProphecyGhost;

use super::{RawMutex as _, RawMutexProvider, RawSyncPrimitivesProvider};

#[cfg(feature = "lock_tracing")]
use super::lock_tracing::{LockType, LockedWitness};

/// A spin-enabled wrapper around [`RawMutex`](super::RawMutex) to reduce the number of unnecessary
/// calls out to the platform.
struct SpinEnabledRawMutex<Platform: RawSyncPrimitivesProvider> {
    /// 0: unlocked
    /// 1: locked, no other threads waiting
    /// 2: locked, and other threads waiting (contended)
    raw: Platform::RawMutex,
}

impl<Platform: RawSyncPrimitivesProvider> SpinEnabledRawMutex<Platform> {
    /// Create a new [`SpinEnabledRawMutex`] from a [`RawMutex`](super::RawMutex).
    #[inline]
    const fn new(raw: Platform::RawMutex) -> Self {
        Self { raw }
    }

    /// Attempts to acquire this mutex without blocking. Returns `true` if the lock was successfully
    /// acquired and `false` otherwise.
    #[inline]
    #[must_use]
    fn try_lock(&self) -> bool {
        self.raw
            .underlying_atomic()
            .compare_exchange(0, 1, Acquire, Relaxed)
            .is_ok()
    }

    /// Acquires this mutex, blocking the current thread until it is able to do so.
    #[inline]
    fn lock(&self) {
        if self.try_lock() {
            // Acquired immediately, nice!
        } else {
            self.lock_contended();
        }
    }

    /// Could not _immediately_ acquire the mutex, there might be some contention to account for.
    #[cold]
    fn lock_contended(&self) {
        // Spin first to speed things up if the lock is released quickly.
        let mut state = self.spin();

        // If it's unlocked now, attempt to take the lock without marking it as contended.
        if state == 0 {
            match self
                .raw
                .underlying_atomic()
                .compare_exchange(0, 1, Acquire, Relaxed)
            {
                Ok(_) => return, // Locked!
                Err(s) => state = s,
            }
        }

        loop {
            // Put the lock in contended state.
            // We avoid an unnecessary write if it as already set to 2,
            // to be friendlier for the caches.
            if state != 2 && self.raw.underlying_atomic().swap(2, Acquire) == 0 {
                // We changed it from 0 to 2, so we just successfully locked it.
                return;
            }

            // Wait for change in state, assuming it is still 2.
            // ignore the error code as it is non-interruptible
            let _ = self.raw.block(2);

            // Spin again after waking up
            state = self.spin();
        }
    }

    /// Spin for a little while to see if quick release is possible.
    ///
    /// Returns the state of the raw lock as soon as it is in unlocked (0) or contended (2), or when
    /// it has spun for long enough.
    fn spin(&self) -> u32 {
        let mut spin = 100;
        loop {
            // We only use `load` (and not `swap` or `compare_exchange`)
            // while spinning, to be easier on the caches.
            let state = self.raw.underlying_atomic().load(Relaxed);

            // We stop spinning when the mutex is unlocked (0),
            // but also when it's contended (2)
            //
            // Or if we run out of fuel to spin.
            if state != 1 || spin == 0 {
                return state;
            }

            core::hint::spin_loop();
            spin -= 1;
        }
    }

    /// Unlocks this mutex.
    ///
    /// # Safety
    ///
    /// This method may only be called if the mutex is held in the current context, i.e. it must be
    /// paired with a successful call to `lock`, `try_lock`, ...
    #[inline]
    unsafe fn unlock(&self) {
        if self.raw.underlying_atomic().swap(0, Release) == 2 {
            // We only wake up one thread. When that thread locks the mutex, it
            // will mark the mutex as contended (2) (see lock_contended above),
            // which makes sure that any other waiting threads will also be
            // woken up eventually.
            self.raw.wake_one();
        }
    }
}

/// An RAII implementation of a "scoped lock" of a mutex. When this structure is dropped (falls out
/// of scope), the lock will be unlocked.
///
/// The data protected by the mutex can be accessed through this guard via its `Deref` and
/// `DerefMut` implementations.
///
/// This structure is created by [`Mutex::lock`].
pub struct MutexGuard<'a, Platform: RawSyncPrimitivesProvider, T: ?Sized + 'a> {
    mutex: &'a Mutex<Platform, T>,
    _not_send: core::marker::PhantomData<*mut ()>,
    #[cfg(feature = "lock_tracing")]
    locked_witness: Option<LockedWitness>,
}

// SAFETY: Sharing a guard only exposes shared references to `T`, so it is safe
// when `T` itself is `Sync`. The marker keeps the guard from being `Send`.
unsafe impl<Platform: RawSyncPrimitivesProvider, T: Sync + ?Sized> Sync
    for MutexGuard<'_, Platform, T>
{
}

#[verus_verify]
impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> core::ops::Deref
    for MutexGuard<'_, Platform, T>
{
    type Target = T;

    #[verus_verify(external_body)]
    #[verus_spec(value => ensures self.deref_ensures(value))]
    fn deref(&self) -> &T {
        // SAFETY: Access to the guard means that the current thread is the only thread with access
        unsafe { &*self.mutex.data.get() }
    }
}

#[verus_verify]
impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> core::ops::DerefMut
    for MutexGuard<'_, Platform, T>
{
    #[verus_verify(external_body)]
    #[verus_spec(value =>
        ensures
            old(self).deref_mut_ensures(final(self), &*value, &*final(value)),
    )]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Access to the guard means that the current thread is the only thread with access
        unsafe { &mut *self.mutex.data.get() }
    }
}

impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> Drop for MutexGuard<'_, Platform, T> {
    fn drop(&mut self) {
        #[cfg(feature = "lock_tracing")]
        if let Some(witness) = &mut self.locked_witness {
            witness.mark_unlock();
        }

        // SAFETY: Access to the guard means that the current thread is the only thread with access
        unsafe {
            self.mutex.raw.unlock();
        }
    }
}

/// A mutual exclusion primitive useful for protecting shared data, roughly analogous to Rust's
/// [`std::sync::Mutex`](https://doc.rust-lang.org/std/sync/struct.Mutex.html).
///
/// A notable difference from Rust's `std` is that this `Mutex` does not maintain any poisoning
/// information, thus its [`lock`](Self::lock) functionality directly returns a locked guard.
pub struct Mutex<Platform: RawSyncPrimitivesProvider, T: ?Sized> {
    raw: SpinEnabledRawMutex<Platform>,
    /// Ghost lock level, resolved through the handle returned by `new`.
    #[cfg(verus_only)]
    level: Tracked<ProphecyGhost<int>>,
    /// Creation location and registration state for lock tracing.
    #[cfg(feature = "lock_tracing")]
    creation: super::lock_tracing::Creation,
    // NOTE: `data` must be the last field because T may be ?Sized
    data: UnsafeCell<T>,
}

#[verus_verify]
impl<Platform: RawSyncPrimitivesProvider, T> Mutex<Platform, T> {
    /// Returns a new mutex wrapping the given value.
    #[inline]
    #[cfg_attr(feature = "lock_tracing", track_caller)]
    #[verus_verify(external_body)]
    #[verus_spec(mutex =>
        with Ghost(inv): Ghost<LockInv<'_, T>> -> level: Tracked<ProphecyGhost<int>>,
        requires
            inv(&val),
        ensures
            mutex.inv() == inv,
            mutex.level() == level@.value(),
    )]
    pub const fn new(val: T) -> Self {
        proof_with! {|= Tracked::assume_new()}
        Self {
            raw: SpinEnabledRawMutex::new(<Platform as RawMutexProvider>::RawMutex::INIT),
            #[cfg(verus_only)]
            level: Tracked::assume_new(),
            #[cfg(feature = "lock_tracing")]
            creation: super::lock_tracing::Creation::new(),
            data: UnsafeCell::new(val),
        }
    }

    /// Consumes this mutex and returns the protected value.
    #[cfg(not(feature = "lock_tracing"))]
    #[verus_verify(external)]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }

    /// Consumes this mutex and returns the protected value.
    #[cfg(feature = "lock_tracing")]
    #[verus_verify(external)]
    pub fn into_inner(mut self) -> T {
        self.creation
            .record_destruction_if_registered(LockType::Mutex, self.raw.raw.underlying_atomic());
        let this = core::mem::ManuallyDrop::new(self);
        // SAFETY: `self` is consumed and its destructor is suppressed, so the
        // protected value can be moved out exactly once.
        unsafe { core::ptr::read(&raw const this.data).into_inner() }
    }
}

// SAFETY: `Mutex<T>` inherits `Send` from `T`.
unsafe impl<Platform: RawSyncPrimitivesProvider, T: Send + ?Sized> Send for Mutex<Platform, T> {}
// SAFETY: `Mutex` provides mutually exclusive access to `T`, so it's OK to
// share a reference to it between threads as long as `T` can be _sent_ between
// threads.
unsafe impl<Platform: RawSyncPrimitivesProvider, T: Send + ?Sized> Sync for Mutex<Platform, T> {}

#[verus_verify]
impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> Mutex<Platform, T> {
    /// Attempts to acquire this mutex without blocking.
    #[inline]
    #[track_caller]
    #[verus_verify(external)]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, Platform, T>> {
        #[cfg(feature = "lock_tracing")]
        self.creation
            .ensure_registered(LockType::Mutex, || self.raw.raw.underlying_atomic());

        #[cfg(feature = "lock_tracing")]
        let attempt = super::lock_tracing::LockTracker::begin_lock_attempt(
            LockType::Mutex,
            self.raw.raw.underlying_atomic(),
        );

        if !self.raw.try_lock() {
            return None;
        }

        Some(MutexGuard {
            mutex: self,
            _not_send: core::marker::PhantomData,
            #[cfg(feature = "lock_tracing")]
            locked_witness: attempt.map(super::lock_tracing::LockTracker::mark_lock),
        })
    }

    #[inline]
    #[track_caller]
    #[verus_verify(external_body)]
    #[verus_spec(guard =>
        with Tracked(held): Tracked<&mut HeldLocks>,
        requires
            old(held).can_acquire(self.level()),
        ensures
            guard.acquire_ensures(self),
            final(held)@ == old(held)@.insert(self.level(), self.id()),
    )]
    pub fn lock(&self) -> MutexGuard<'_, Platform, T> {
        Platform::might_block();

        #[cfg(feature = "lock_tracing")]
        self.creation
            .ensure_registered(LockType::Mutex, || self.raw.raw.underlying_atomic());

        #[cfg(feature = "lock_tracing")]
        let attempt = super::lock_tracing::LockTracker::begin_lock_attempt(
            LockType::Mutex,
            self.raw.raw.underlying_atomic(),
        );

        self.raw.lock();

        MutexGuard {
            mutex: self,
            _not_send: core::marker::PhantomData,
            #[cfg(feature = "lock_tracing")]
            locked_witness: attempt.map(super::lock_tracing::LockTracker::mark_lock),
        }
    }

    /// Returns a mutable reference to the underlying data.
    ///
    /// This is safe because we have `&mut self`, so no other threads can access
    /// the data.
    #[verus_verify(external)]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

#[cfg(feature = "lock_tracing")]
impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> Drop for Mutex<Platform, T> {
    fn drop(&mut self) {
        self.creation
            .record_destruction_if_registered(LockType::Mutex, self.raw.raw.underlying_atomic());
    }
}
