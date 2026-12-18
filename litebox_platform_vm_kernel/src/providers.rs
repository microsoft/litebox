// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Thread-local storage and the platform root key.

use crate::{VmKernel, per_cpu::with_per_cpu_variables};
use litebox_platform::key::{DerivedKeyError, DerivedKeyProvider, RootKey, software};

pub const PRK_LEN: usize = 32;

// Safety: the pointer is stored per CPU, and there is one thread per CPU; a
// kernel thread, which may move between CPUs, has none. It starts as null and
// is only changed by `replace_thread_local_storage`.
unsafe impl litebox::platform::ThreadLocalStorageProvider for VmKernel {
    fn get_thread_local_storage() -> *mut () {
        assert_no_kthread();
        with_per_cpu_variables(|pcv| pcv.tls.get())
    }

    unsafe fn replace_thread_local_storage(value: *mut ()) -> *mut () {
        assert_no_kthread();
        with_per_cpu_variables(|pcv| pcv.tls.replace(value))
    }
}

fn assert_no_kthread() {
    assert!(
        !crate::kthread::in_kthread(),
        "a kernel thread has no thread-local storage"
    );
}

static PRK_ONCE: spin::Once<[u8; PRK_LEN]> = spin::Once::new();

/// Call before user execution; otherwise key derivation is unavailable.
/// The kernel should wipe its input copy; the stored PRK lives until reset.
///
/// # Panics
///
/// Panics if the PRK is already set.
pub fn set_platform_root_key(key: &[u8; PRK_LEN]) {
    let mut installed = false;
    PRK_ONCE.call_once(|| {
        installed = true;
        *key
    });
    assert!(installed, "the platform root key is already set");
}

/// The VM kernel has no per-boot root, so it cannot provide an attestation key.
pub struct PlatformRootKeys;

impl DerivedKeyProvider for PlatformRootKeys {
    fn can_derive(&self, root: RootKey) -> bool {
        root == RootKey::Persistent && PRK_ONCE.get().is_some()
    }

    fn derive_hmac_sha256(
        &self,
        root: RootKey,
        context: &[u8],
        output: &mut [u8],
    ) -> Result<(), DerivedKeyError> {
        if root != RootKey::Persistent {
            return Err(DerivedKeyError::Unavailable);
        }
        let prk = PRK_ONCE.get().ok_or(DerivedKeyError::Unavailable)?;
        software::derive_hmac_sha256(prk, context, output)
    }
}
