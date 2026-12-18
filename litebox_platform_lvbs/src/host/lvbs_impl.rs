// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! An implementation of [`HostInterface`] for LVBS

use crate::{Errno, HostInterface, host::per_cpu_variables::with_per_cpu_variables};
use core::fmt::Write as _;
use digest::Digest;
use litebox_platform::key::{
    DerivedKeyError, DerivedKeyProvider, P384Operation, RootKey, software,
};
use zeroize::Zeroizing;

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

// The PRK lives only in `crate::vault`. Never expose a raw PRK getter; use
impl DerivedKeyProvider for &'static LvbsLinuxKernel {
    fn can_derive(&self, root: RootKey) -> bool {
        root == RootKey::Persistent && crate::vault::is_installed()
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
        crate::vault::run(context, output, software::derive_hmac_sha256)
    }

    fn compute_p384(
        &self,
        label: &[u8],
        operation: P384Operation,
        output: &mut [u8],
    ) -> Result<(), DerivedKeyError> {
        // Both the per-boot root and the private scalar stay on the wiped vault stack.
        let nonce = per_boot_nonce().ok_or(DerivedKeyError::Unavailable)?;
        crate::vault::run(label, output, move |prk, label, output| {
            let root = per_boot_key_from_prk_and_nonce(prk, nonce);
            software::compute_p384(&*root, label, operation, output)
        })
    }
}

const PBK_LEN: usize = 32;
const PER_BOOT_NONCE_LEN: usize = 32;

/// Random per-boot nonce from which, with the PRK, the per-boot key is derived.
/// It is not secret: it reveals nothing without the PRK.
fn per_boot_nonce() -> Option<&'static [u8; PER_BOOT_NONCE_LEN]> {
    static PER_BOOT_NONCE: spin::Once<[u8; PER_BOOT_NONCE_LEN]> = spin::Once::new();
    PER_BOOT_NONCE
        .try_call_once(|| {
            let mut nonce = [0u8; PER_BOOT_NONCE_LEN];
            for chunk in nonce.chunks_mut(8) {
                chunk.copy_from_slice(&rdrand_u64().ok_or(())?.to_le_bytes()[..chunk.len()]);
            }
            Ok::<_, ()>(nonce)
        })
        .ok()
}

const RDRAND_RETRY_ATTEMPTS: u32 = 10;

fn rdrand_u64() -> Option<u64> {
    for _ in 0..RDRAND_RETRY_ATTEMPTS {
        let mut word = 0;
        // Safety: `RDRAND` is available on the LVBS target CPUs. A false
        // carry flag means random data is temporarily unavailable.
        if unsafe { core::arch::x86_64::_rdrand64_step(&mut word) } == 1 {
            return Some(word);
        }
        core::hint::spin_loop();
    }
    None
}

fn per_boot_key_from_prk_and_nonce(
    prk: &[u8],
    nonce: &[u8; PER_BOOT_NONCE_LEN],
) -> Zeroizing<[u8; PBK_LEN]> {
    Zeroizing::new(
        sha2::Sha256::new()
            .chain_update(b"litebox-lvbs-pbk-v1")
            .chain_update(prk)
            .chain_update(nonce)
            .finalize()
            .into(),
    )
}

pub struct HostLvbsInterface;

impl HostLvbsInterface {}

impl HostInterface for HostLvbsInterface {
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
