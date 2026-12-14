// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Trusted but unverified specifications for RWLock.

// Expand in the implementation crate to avoid a dependency cycle.
#[macro_export]
macro_rules! register_rwlock_specs {
    () => {
        use crate::sync::{RawSyncPrimitivesProvider, RwLock, RwLockReadGuard, RwLockWriteGuard};
        use vstd::prelude::*;

        use $crate::litebox_platform::{GuardSpec, LockSpec};

        verus! {

        #[verifier::external_type_specification]
        #[verifier::external_body]
        #[verifier::reject_recursive_types(Platform)]
        #[verifier::accept_recursive_types(T)]
        pub struct ExRwLock<Platform: RawSyncPrimitivesProvider, T: ?Sized>(RwLock<Platform, T>);

        #[verifier::external_type_specification]
        #[verifier::external_body]
        #[verifier::reject_recursive_types(Platform)]
        #[verifier::accept_recursive_types(T)]
        pub struct ExRwLockReadGuard<'a, Platform: RawSyncPrimitivesProvider, T: ?Sized>(
            RwLockReadGuard<'a, Platform, T>,
        );

        #[verifier::external_type_specification]
        #[verifier::external_body]
        #[verifier::reject_recursive_types(Platform)]
        #[verifier::accept_recursive_types(T)]
        pub struct ExRwLockWriteGuard<'a, Platform: RawSyncPrimitivesProvider, T: ?Sized>(
            RwLockWriteGuard<'a, Platform, T>,
        );

        impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> LockSpec<T> for RwLock<Platform, T> {
            uninterp spec fn inv(&self) -> spec_fn(&T) -> bool;

            uninterp spec fn id(&self) -> int;

            uninterp spec fn level(&self) -> int;
        }

        impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> GuardSpec<T>
            for RwLockReadGuard<'_, Platform, T>
        {
            type Lock = RwLock<Platform, T>;

            uninterp spec fn lock(&self) -> &Self::Lock;

            uninterp spec fn value(&self) -> &T;
        }

        impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> GuardSpec<T>
            for RwLockWriteGuard<'_, Platform, T>
        {
            type Lock = RwLock<Platform, T>;

            uninterp spec fn lock(&self) -> &Self::Lock;

            uninterp spec fn value(&self) -> &T;
        }

        }
    };
}

pub use crate::register_rwlock_specs;
