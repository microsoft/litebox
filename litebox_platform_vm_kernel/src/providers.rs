// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Thread-local storage and key derivation.

use crate::{VmKernel, per_cpu::with_per_cpu_variables};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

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

/// The root keys: the platform root key (PRK), and the per-boot nonce from
/// which, with the PRK, each use derives the per-boot root key (see
/// [`per_boot_key`]).
struct RootKeys {
    prk: spin::Once<[u8; PRK_LEN]>,
    /// Random, set at the first use of the per-boot root key. Not secret: it
    /// reveals nothing without the PRK.
    per_boot_nonce: spin::Once<[u8; PER_BOOT_NONCE_LEN]>,
}

static ROOT_KEYS: RootKeys = RootKeys {
    prk: spin::Once::new(),
    per_boot_nonce: spin::Once::new(),
};

const PER_BOOT_KEY_LEN: usize = 32;
const PER_BOOT_NONCE_LEN: usize = 32;

/// Call before user execution; otherwise key derivation is unavailable.
/// The kernel should wipe its input copy; the stored PRK lives until reset.
///
/// # Panics
///
/// Panics if the PRK is already set.
pub fn set_platform_root_key(key: &[u8; PRK_LEN]) {
    let mut installed = false;
    ROOT_KEYS.prk.call_once(|| {
        installed = true;
        *key
    });
    assert!(installed, "the platform root key is already set");
}

/// The per-boot root key (`RootKey::PerBoot`): SHA-256(label || PRK ||
/// nonce), with the per-boot nonce from the hardware's CSPRNG, as the legacy
/// LVBS platform's (but for the label, and outside a vault); `None` without
/// a PRK.
fn per_boot_key() -> Option<Zeroizing<[u8; PER_BOOT_KEY_LEN]>> {
    let prk = ROOT_KEYS.prk.get()?;
    let nonce = ROOT_KEYS.per_boot_nonce.call_once(|| {
        let mut nonce = [0; PER_BOOT_NONCE_LEN];
        litebox_hal::rng::hardware()
            .fill(&mut nonce)
            .expect("the hardware CSPRNG for the per-boot nonce");
        nonce
    });
    Some(Zeroizing::new(
        Sha256::new()
            .chain_update(b"litebox-vm-kernel-pbk-v1")
            .chain_update(prk)
            .chain_update(nonce)
            .finalize()
            .into(),
    ))
}

impl litebox::platform::DerivedKeyProvider for VmKernel {
    fn derive_key<E>(
        &self,
        kdf: Option<fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>>,
        params: litebox::platform::KDFParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        let Some(prk) = ROOT_KEYS.prk.get() else {
            return Err(litebox::platform::DerivedKeyError::UnsupportedRebootPersistentKey);
        };
        match kdf {
            None => Err(litebox::platform::DerivedKeyError::ShimKDFRequired),
            Some(kdf) => Ok(kdf(prk, params)?),
        }
    }

    /// Only for the per-boot root key: reboot-persistent keys are only
    /// exposed via `derive_key`. The keys live on the stack, wiped after use.
    fn compute_with_derived_key<E, const KEY_LEN: usize>(
        &self,
        root: litebox::platform::RootKey,
        shim_kdf: fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>,
        key_context: &[u8],
        op: fn(&[u8], litebox::platform::ComputeParams) -> Result<(), E>,
        params: litebox::platform::ComputeParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        use litebox::platform::{DerivedKeyError, KDFParams, RootKey};
        if root == RootKey::Persistent {
            return Err(DerivedKeyError::UnsupportedRebootPersistentKey);
        }
        let per_boot_key = per_boot_key().ok_or(DerivedKeyError::KeyUnavailable)?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        shim_kdf(
            &per_boot_key[..],
            KDFParams {
                context: key_context,
                output: &mut key[..],
            },
        )?;
        drop(per_boot_key);
        Ok(op(&key[..], params)?)
    }
}
