// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Trusted but unverified specifications for Mutex.

// Expand in the implementation crate to avoid a dependency cycle.
#[macro_export]
macro_rules! register_mutex_specs {
    () => {
        use crate::sync::{
            Mutex, MutexGuard, RawMutex, RawMutexProvider, RawSyncPrimitivesProvider, WaitWakerProvider,
        };
        use vstd::prelude::*;

        use $crate::litebox_platform::{GuardSpec, LockSpec};

        verus! {

        #[verifier::external_trait_specification]
        pub trait ExRawMutex: Send + Sync + 'static {
            type ExternalTraitSpecificationFor: RawMutex;
        }

        #[verifier::external_trait_specification]
        pub trait ExRawMutexProvider {
            type ExternalTraitSpecificationFor: RawMutexProvider;
            type RawMutex: RawMutex;
        }

        #[verifier::external_trait_specification]
        pub trait ExRawSyncPrimitivesProvider: RawMutexProvider + Sync + 'static {
            type ExternalTraitSpecificationFor: RawSyncPrimitivesProvider;
        }

        #[verifier::external_trait_specification]
        pub trait ExWaitWakerProvider {
            type ExternalTraitSpecificationFor: WaitWakerProvider;
        }

        #[verifier::external_type_specification]
        #[verifier::external_body]
        #[verifier::reject_recursive_types(Platform)]
        #[verifier::accept_recursive_types(T)]
        pub struct ExMutex<Platform: RawSyncPrimitivesProvider, T: ?Sized>(Mutex<Platform, T>);

        #[verifier::external_type_specification]
        #[verifier::external_body]
        #[verifier::reject_recursive_types(Platform)]
        #[verifier::accept_recursive_types(T)]
        pub struct ExMutexGuard<'a, Platform: RawSyncPrimitivesProvider, T: ?Sized + 'a>(
            MutexGuard<'a, Platform, T>,
        );

        impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> LockSpec<T> for Mutex<Platform, T> {
            uninterp spec fn inv(&self) -> spec_fn(&T) -> bool;

            uninterp spec fn id(&self) -> int;

            uninterp spec fn level(&self) -> int;
        }

        impl<Platform: RawSyncPrimitivesProvider, T: ?Sized> GuardSpec<T> for MutexGuard<'_, Platform, T> {
            type Lock = Mutex<Platform, T>;

            uninterp spec fn lock(&self) -> &Self::Lock;

            uninterp spec fn value(&self) -> &T;
        }

        }
    };
}

pub use crate::register_mutex_specs;
