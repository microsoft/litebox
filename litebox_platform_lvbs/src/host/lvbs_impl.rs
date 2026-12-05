// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! An implementation of [`HostInterface`] for LVBS

use crate::{Errno, HostInterface, host::per_cpu_variables::with_per_cpu_variables};
use core::fmt::Write as _;
use litebox_common_lvbs::PRK_LEN;
use zeroize::Zeroize as _;

pub type LvbsLinuxKernel = crate::LinuxKernel<HostLvbsInterface>;

#[cfg(not(test))]
mod alloc {
    use crate::HostInterface;

    const HEAP_ORDER: usize = 25;

    #[global_allocator]
    static LVBS_ALLOCATOR: litebox::mm::allocator::SafeZoneAllocator<
        'static,
        HEAP_ORDER,
        super::LvbsLinuxKernel,
    > = litebox::mm::allocator::SafeZoneAllocator::new();

    impl litebox::mm::allocator::MemoryProvider for super::LvbsLinuxKernel {
        fn alloc(layout: &core::alloc::Layout) -> Option<(usize, usize)> {
            super::HostLvbsInterface::alloc(layout)
        }

        unsafe fn free(addr: usize) {
            unsafe { super::HostLvbsInterface::free(addr) }
        }
    }

    impl crate::mm::MemoryProvider for super::LvbsLinuxKernel {
        const GVA_OFFSET: x86_64::VirtAddr = x86_64::VirtAddr::new(crate::GVA_OFFSET);
        const PRIVATE_PTE_MASK: u64 = 0;

        fn mem_allocate_pages(order: u32) -> Option<*mut u8> {
            LVBS_ALLOCATOR.allocate_pages(order)
        }

        unsafe fn mem_free_pages(ptr: *mut u8, order: u32) {
            unsafe {
                LVBS_ALLOCATOR.free_pages(ptr, order);
            }
        }

        unsafe fn mem_fill_pages(start: usize, size: usize) {
            unsafe { LVBS_ALLOCATOR.fill_pages(start, size) };
        }
    }
}

#[cfg(test)]
impl crate::mm::MemoryProvider for LvbsLinuxKernel {
    const GVA_OFFSET: x86_64::VirtAddr = x86_64::VirtAddr::new(crate::GVA_OFFSET);
    const PRIVATE_PTE_MASK: u64 = 0;

    fn mem_allocate_pages(_order: u32) -> Option<*mut u8> {
        unimplemented!("not used in tests")
    }

    unsafe fn mem_free_pages(_ptr: *mut u8, _order: u32) {
        unimplemented!("not used in tests")
    }

    unsafe fn mem_fill_pages(_start: usize, _size: usize) {
        unimplemented!("not used in tests")
    }
}

impl LvbsLinuxKernel {
    // TODO: replace it with actual implementation (e.g., atomically increment PID/TID)
    pub fn init_task(&self) -> litebox_common_linux::TaskParams {
        litebox_common_linux::TaskParams {
            pid: 1,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            euid: 1000,
            egid: 1000,
        }
    }
}

unsafe impl litebox::platform::ThreadLocalStorageProvider for LvbsLinuxKernel {
    fn get_thread_local_storage() -> *mut () {
        let tls = with_per_cpu_variables(|pcv| pcv.tls.get());
        tls.as_mut_ptr::<()>()
    }

    unsafe fn replace_thread_local_storage(value: *mut ()) -> *mut () {
        with_per_cpu_variables(|pcv| {
            let old = pcv.tls.get();
            pcv.tls.set(x86_64::VirtAddr::new(value as u64));
            old.as_u64() as *mut ()
        })
    }
}

impl litebox::platform::CrngProvider for LvbsLinuxKernel {
    /// SymCrypt's global DRBG, bound to the TPM-backed PRK when the PRK is installed.
    fn fill_bytes_crng(&self, buf: &mut [u8]) {
        assert!(
            CRYPTO_INIT.is_completed(),
            "CRNG used before the platform root key was set"
        );
        litebox_crypto::random(buf);
    }
}

/// Completed once SymCrypt is initialized and its global DRBG is bound to the PRK.
static CRYPTO_INIT: spin::Once<()> = spin::Once::new();

const CRNG_PRK_LABEL: &[u8] = b"litebox-lvbs-crng-prk-v1";

/// Initialize SymCrypt and bind its global DRBG to the platform root key.
/// Called by every PRK installer once the vault holds the PRK; all callers
/// return only after the binding is complete.
///
/// SymCrypt's DRBG is seeded from RDRAND; mixing in `label || PRK` (inside
/// the vault, so the PRK never leaves it) makes all later output depend on
/// the TPM-backed PRK as well. Reseeds only add RDRAND entropy to the existing
/// state, so the PRK's contribution persists. `litebox_crypto` never serves
/// output from SymCrypt's small-request cache, so no bytes generated before
/// the binding are returned after it.
pub(crate) fn init_crypto() {
    CRYPTO_INIT.call_once(|| {
        // Safety: the vault hooks serve arena memory that is aligned, exclusive
        // to the CPU holding the slot, and released in LIFO order, and fill
        // randomness from a private DRBG (see `vault::PLATFORM_HOOKS`).
        unsafe { litebox_crypto::set_platform_hooks(crate::vault::PLATFORM_HOOKS) };
        litebox_crypto::init();
        crate::vault::with_prk(&mut (), |prk, ()| {
            let mut input = [0u8; CRNG_PRK_LABEL.len() + PRK_LEN];
            input[..CRNG_PRK_LABEL.len()].copy_from_slice(CRNG_PRK_LABEL);
            input[CRNG_PRK_LABEL.len()..].copy_from_slice(prk);
            litebox_crypto::provide_entropy(&input);
            input.zeroize();
        })
        .unwrap_or_else(|_| panic!("platform root key not installed"));
    });
}

// The PRK lives only in `crate::vault`. Never expose a raw PRK getter; use
// `DerivedKeyProvider`. `derive_key` uses the PRK; `compute_with_derived_key`
// supports only the per-boot key (`RootKey::PerBoot`) derived from it.

impl litebox::platform::DerivedKeyProvider for LvbsLinuxKernel {
    fn derive_key<E>(
        &self,
        kdf: Option<fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>>,
        params: litebox::platform::KDFParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        use crate::vault::{Input, Kdf};
        use litebox::platform::DerivedKeyError;

        let Some(kdf) = kdf else {
            return Err(DerivedKeyError::ShimKDFRequired);
        };
        let stage = Kdf {
            f: kdf,
            context: Input::new(params.context),
        };
        crate::vault::run(&stage, params.output).map_err(|_| DerivedKeyError::KeyUnavailable)??;
        Ok(())
    }

    fn compute_with_derived_key<E, const KEY_LEN: usize>(
        &self,
        root: litebox::platform::RootKey,
        kdf: fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>,
        key_context: &[u8],
        op: fn(&[u8], litebox::platform::ComputeParams) -> Result<(), E>,
        params: litebox::platform::ComputeParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        use crate::vault::{Compute, Input, Kdf, Then};
        use litebox::platform::{DerivedKeyError, RootKey};

        if root != RootKey::PerBoot {
            return Err(DerivedKeyError::UnsupportedRebootPersistentKey);
        }

        // The vault derives the per-boot key from the PRK first; `kdf` is passed
        // only the per-boot key, and `op` only the derived key. Both stay on the
        // vault stack.
        let kdf_op = Then::<_, _, KEY_LEN>(
            Kdf {
                f: kdf,
                context: Input::new(key_context),
            },
            Compute {
                f: op,
                input: Input::new(params.input),
            },
        );
        let stage = Then::<_, _, PBK_LEN>(
            PerBootKey {
                nonce: per_boot_nonce(self),
            },
            kdf_op,
        );
        crate::vault::run(&stage, params.output).map_err(|_| DerivedKeyError::KeyUnavailable)??;
        Ok(())
    }
}

const PBK_LEN: usize = 32;
const PER_BOOT_NONCE_LEN: usize = 32;

/// Random per-boot nonce from which, with the PRK, the per-boot key is derived.
/// It is not secret: it reveals nothing without the PRK.
fn per_boot_nonce(platform: &LvbsLinuxKernel) -> &'static [u8; PER_BOOT_NONCE_LEN] {
    use litebox::platform::CrngProvider as _;

    static PER_BOOT_NONCE: spin::Once<[u8; PER_BOOT_NONCE_LEN]> = spin::Once::new();
    PER_BOOT_NONCE.call_once(|| {
        let mut nonce = [0u8; PER_BOOT_NONCE_LEN];
        platform.fill_bytes_crng(&mut nonce);
        nonce
    })
}

/// Vault stage deriving the per-boot key (PBK) from the PRK and the per-boot
/// nonce: PBK = HKDF-SHA256(ikm = PRK, salt = nonce, info = label). Being
/// platform code, it is called directly rather than through a retpoline.
struct PerBootKey {
    /// In the kernel image, which the vault maps.
    nonce: &'static [u8; PER_BOOT_NONCE_LEN],
}

const PBK_LABEL: &[u8] = b"litebox-lvbs-pbk-v2";

impl<E> crate::vault::Stage<E> for PerBootKey {
    unsafe fn run(&self, prk: &[u8], output: &mut [u8]) -> Result<(), E> {
        // `Then::<_, _, PBK_LEN>` sizes `output`, and HKDF-SHA256 accepts any
        // PBK_LEN-sized output, so this cannot fail (a panic may be fatal
        // inside the vault).
        debug_assert_eq!(output.len(), PBK_LEN);
        litebox_crypto::hkdf(
            litebox_crypto::HkdfHash::Sha256,
            prk,
            self.nonce,
            PBK_LABEL,
            output,
        )
        .expect("HKDF-SHA256 with a 32-byte output cannot fail");
        Ok(())
    }
}

pub struct HostLvbsInterface;

impl HostLvbsInterface {}

impl HostInterface for HostLvbsInterface {
    fn send_ip_packet(_packet: &[u8]) -> Result<usize, Errno> {
        unimplemented!()
    }

    fn receive_ip_packet(_packet: &mut [u8]) -> Result<usize, Errno> {
        unimplemented!()
    }

    fn log(msg: &str) {
        crate::crash_log::crash_logger()
            .write_str(msg)
            .expect("Failed to write log");
    }

    fn alloc(_layout: &core::alloc::Layout) -> Option<(usize, usize)> {
        // Called on OOM. Must not panic so that fallible callers see the failure.
        None
    }

    unsafe fn free(_addr: usize) {
        unimplemented!()
    }

    fn exit() -> ! {
        unimplemented!()
    }

    fn terminate(_reason_set: u64, _reason_code: u64) -> ! {
        unimplemented!()
    }

    fn wake_many(_mutex: &core::sync::atomic::AtomicU32, _n: usize) -> Result<usize, Errno> {
        unimplemented!()
    }

    fn block_or_maybe_timeout(
        _mutex: &core::sync::atomic::AtomicU32,
        _val: u32,
        _timeout: Option<core::time::Duration>,
    ) -> Result<(), Errno> {
        unimplemented!()
    }

    fn switch(_result: u64) -> ! {
        unimplemented!()
    }
}
