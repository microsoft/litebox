// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The C symbols SymCrypt imports (`symcrypt/imports.txt`).
//!
//! - Callbacks: allocation (kernel heap, or the platform's scratch allocator,
//!   e.g., the LVBS vault arena), real mutexes, and randomness (the platform's
//!   private source if it claims the request, else SymCrypt's global DRBG).
//! - `litebox_symcrypt_entropy` (SymCrypt's `TEE_GenerateRandom` import):
//!   hardware/OS entropy that seeds SymCrypt's DRBG. It must never call back
//!   into the DRBG.
//! - `litebox_symcrypt_fatal` (SymCrypt's `TEE_Panic` import): panic.
//! - Stack protector: `__stack_chk_guard` always; `__stack_chk_fail` and
//!   `qsort` only where no libc provides them.

use crate::ffi;
use alloc::alloc::{Layout, alloc, dealloc};
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use zeroize::Zeroize as _;

/// Platform hooks for restricted contexts (e.g., the LVBS vault, where secrets
/// must stay in memory that only the vault maps).
#[derive(Clone, Copy)]
pub struct PlatformHooks {
    /// Serve a SymCrypt scratch allocation of `size` bytes, or return `None`
    /// to fall back to the kernel heap.
    pub scratch_alloc: unsafe fn(size: usize) -> Option<*mut u8>,
    /// Release `ptr` and return `true` if it came from `scratch_alloc`;
    /// return `false` for any other pointer.
    pub scratch_free: unsafe fn(ptr: *mut u8) -> bool,
    /// Fill `buf` with random bytes for SymCrypt's internal use (ECDSA nonces,
    /// blinding) and return `true`, or return `false` to use SymCrypt's global
    /// DRBG.
    pub random: unsafe fn(buf: &mut [u8]) -> bool,
}

/// Alignment SymCrypt requires for allocations (`SYMCRYPT_ASYM_ALIGN_VALUE`).
pub const SCRATCH_ALIGN: usize = ffi::SYMCRYPT_ASYM_ALIGN_VALUE;

static HOOKS: spin::Once<PlatformHooks> = spin::Once::new();

/// Install the platform hooks. Only the first call takes effect.
///
/// # Safety
///
/// SymCrypt writes through every pointer `scratch_alloc` returns, so the hooks
/// must uphold, for every call on any CPU:
///
/// - `scratch_alloc` returns either `None` or a pointer aligned to
///   [`SCRATCH_ALIGN`], valid for reads and writes of `size` bytes, not
///   aliased by any other live allocation, and valid until it is passed to
///   `scratch_free`.
/// - `scratch_free` returns `true` exactly for pointers from `scratch_alloc`
///   (each released once), and `false` for all others, without touching them.
///   SymCrypt frees in LIFO order within one operation.
/// - The hooks are reentrant across CPUs, and state they keep (e.g., a
///   per-CPU arena) is not shared by concurrent callers.
/// - `random` either fills all of `buf` with output that is unpredictable to
///   an attacker, or returns `false` without claiming to.
pub unsafe fn set_platform_hooks(hooks: PlatformHooks) {
    HOOKS.call_once(|| hooks);
}

/// Heap allocations carry their size in a header, so `free` can rebuild the layout.
const HEAP_HEADER: usize = SCRATCH_ALIGN;

#[unsafe(no_mangle)]
extern "C" fn SymCryptCallbackAlloc(size: usize) -> *mut c_void {
    if let Some(hooks) = HOOKS.get()
        // Safety: `set_platform_hooks` requires the hook to be sound.
        && let Some(ptr) = unsafe { (hooks.scratch_alloc)(size) }
    {
        return ptr.cast();
    }
    let Some(total) = size.checked_add(HEAP_HEADER) else {
        return core::ptr::null_mut();
    };
    let Ok(layout) = Layout::from_size_align(total, SCRATCH_ALIGN) else {
        return core::ptr::null_mut();
    };
    // Safety: nonzero size (at least the header).
    let base = unsafe { alloc(layout) };
    if base.is_null() {
        return core::ptr::null_mut();
    }
    // Safety: `base` is valid for `total` bytes and aligned for `usize`.
    #[allow(clippy::cast_ptr_alignment, reason = "`base` is SCRATCH_ALIGN-aligned")]
    unsafe {
        base.cast::<usize>().write(total);
        base.add(HEAP_HEADER).cast()
    }
}

#[unsafe(no_mangle)]
extern "C" fn SymCryptCallbackFree(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    if let Some(hooks) = HOOKS.get()
        // Safety: `set_platform_hooks` requires the hook to be sound.
        && unsafe { (hooks.scratch_free)(ptr.cast()) }
    {
        return;
    }
    // Safety: `ptr` came from the heap path of `SymCryptCallbackAlloc`.
    #[allow(
        clippy::cast_ptr_alignment,
        reason = "the header is SCRATCH_ALIGN-aligned"
    )]
    unsafe {
        let base = ptr.cast::<u8>().sub(HEAP_HEADER);
        let total = base.cast::<usize>().read();
        dealloc(
            base,
            Layout::from_size_align_unchecked(total, SCRATCH_ALIGN),
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn SymCryptCallbackRandom(buffer: *mut u8, size: usize) -> ffi::SymCryptError {
    if size == 0 {
        return ffi::SYMCRYPT_NO_ERROR;
    }
    // Safety: SymCrypt passes a writable buffer of `size` bytes.
    let buf = unsafe { core::slice::from_raw_parts_mut(buffer, size) };
    if let Some(hooks) = HOOKS.get()
        // Safety: `set_platform_hooks` requires the hook to be sound.
        && unsafe { (hooks.random)(buf) }
    {
        return ffi::SYMCRYPT_NO_ERROR;
    }
    global_random(buf);
    ffi::SYMCRYPT_NO_ERROR
}

/// SymCrypt's module RNG keeps a cache of up to this many bytes for smaller
/// requests (`RANDOM_NUM_CACHE_SIZE`); requests at least this large bypass it.
const DRBG_CACHE_BYPASS_LEN: usize = 128;

/// Output from SymCrypt's global DRBG. Every request bypasses the module's
/// output cache: cached bytes would survive `SymCryptProvideEntropy`, so
/// output generated before a platform binding could be returned after it.
pub(crate) fn global_random(buf: &mut [u8]) {
    hosted::reseed_after_fork();
    if buf.len() >= DRBG_CACHE_BYPASS_LEN {
        // Safety: valid writable buffer.
        unsafe { ffi::SymCryptRandom(buf.as_mut_ptr(), buf.len()) };
    } else {
        let mut block = [0u8; DRBG_CACHE_BYPASS_LEN];
        // Safety: valid writable buffer.
        unsafe { ffi::SymCryptRandom(block.as_mut_ptr(), block.len()) };
        buf.copy_from_slice(&block[..buf.len()]);
        block.zeroize();
    }
}

/// A spin lock that also masks interrupts in the kernel, so an interrupt
/// handler on the same CPU can never wait on a lock its CPU holds.
struct RawLock {
    locked: AtomicBool,
    interrupts_were_enabled: AtomicBool,
}

#[unsafe(no_mangle)]
extern "C" fn SymCryptCallbackAllocateMutexFastInproc() -> *mut c_void {
    alloc::boxed::Box::into_raw(alloc::boxed::Box::new(RawLock {
        locked: AtomicBool::new(false),
        interrupts_were_enabled: AtomicBool::new(false),
    }))
    .cast()
}

#[unsafe(no_mangle)]
extern "C" fn SymCryptCallbackFreeMutexFastInproc(mutex: *mut c_void) {
    if !mutex.is_null() {
        // Safety: allocated by `SymCryptCallbackAllocateMutexFastInproc`.
        drop(unsafe { alloc::boxed::Box::from_raw(mutex.cast::<RawLock>()) });
    }
}

#[unsafe(no_mangle)]
extern "C" fn SymCryptCallbackAcquireMutexFastInproc(mutex: *mut c_void) {
    // Safety: allocated by `SymCryptCallbackAllocateMutexFastInproc`, never freed while in use.
    let lock = unsafe { &*mutex.cast::<RawLock>() };
    let interrupts_were_enabled = interrupts::disable();
    while lock
        .locked
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    lock.interrupts_were_enabled
        .store(interrupts_were_enabled, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn SymCryptCallbackReleaseMutexFastInproc(mutex: *mut c_void) {
    // Safety: allocated by `SymCryptCallbackAllocateMutexFastInproc`, held by this CPU.
    let lock = unsafe { &*mutex.cast::<RawLock>() };
    let restore = lock.interrupts_were_enabled.load(Ordering::Relaxed);
    lock.locked.store(false, Ordering::Release);
    interrupts::restore(restore);
}

#[cfg(target_os = "none")]
mod interrupts {
    /// Disable interrupts, returning whether they were enabled.
    pub(super) fn disable() -> bool {
        let rflags: u64;
        // Safety: reads RFLAGS and clears IF; ring 0 only (the kernel target).
        unsafe {
            core::arch::asm!("pushfq", "pop {}", "cli", out(reg) rflags, options(nomem, preserves_flags));
        }
        rflags & (1 << 9) != 0
    }

    pub(super) fn restore(enabled: bool) {
        if enabled {
            // Safety: re-enables interrupts that `disable` found enabled.
            unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
        }
    }
}

#[cfg(not(target_os = "none"))]
mod interrupts {
    pub(super) fn disable() -> bool {
        false
    }

    pub(super) fn restore(_enabled: bool) {}
}

/// Fill `buf` with entropy: RDRAND in the kernel, the OS RNG when hosted.
/// This is raw seed material for DRBGs, not general-purpose randomness.
///
/// # Panics
///
/// Panics if the entropy source fails persistently.
pub fn entropy(buf: &mut [u8]) {
    hosted::entropy(buf);
}

#[cfg(target_os = "none")]
mod hosted {
    const RDRAND_RETRY_ATTEMPTS: u32 = 10;

    fn rdrand64() -> u64 {
        for _ in 0..RDRAND_RETRY_ATTEMPTS {
            let mut word = 0;
            // Safety: RDRAND is available on the LVBS target CPUs; a cleared
            // carry flag means random data is temporarily unavailable.
            if unsafe { core::arch::x86_64::_rdrand64_step(&mut word) } == 1 {
                return word;
            }
            core::hint::spin_loop();
        }
        panic!("RDRAND failed persistently");
    }

    pub(super) fn entropy(buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            chunk.copy_from_slice(&rdrand64().to_le_bytes()[..chunk.len()]);
        }
    }

    /// The kernel never forks.
    pub(super) fn reseed_after_fork() {}

    pub(super) fn note_pid() {}
}

#[cfg(not(target_os = "none"))]
mod hosted {
    use core::sync::atomic::{AtomicI64, Ordering};

    pub(super) fn entropy(buf: &mut [u8]) {
        getrandom::fill(buf).expect("OS entropy source failed");
    }

    #[cfg(unix)]
    fn current_pid() -> i64 {
        unsafe extern "C" {
            fn getpid() -> i32;
        }
        // Safety: `getpid` has no preconditions.
        i64::from(unsafe { getpid() })
    }

    #[cfg(not(unix))]
    fn current_pid() -> i64 {
        0
    }

    /// Process that last used the DRBG.
    static OWNER_PID: AtomicI64 = AtomicI64::new(0);
    static RESEED: spin::mutex::SpinMutex<()> = spin::mutex::SpinMutex::new(());

    pub(super) fn note_pid() {
        OWNER_PID.store(current_pid(), Ordering::Release);
    }

    /// SymCrypt's OP-TEE module has no fork detection: a forked child would
    /// continue the parent's DRBG stream. Before any output in a new process,
    /// mix fresh OS entropy into the child's copy of the state.
    pub(super) fn reseed_after_fork() {
        let pid = current_pid();
        if OWNER_PID.load(Ordering::Acquire) == pid {
            return;
        }
        let _guard = RESEED.lock();
        if OWNER_PID.load(Ordering::Acquire) != pid {
            let mut fresh = [0u8; 32];
            entropy(&mut fresh);
            // Safety: valid buffer.
            unsafe { crate::ffi::SymCryptProvideEntropy(fresh.as_ptr(), fresh.len()) };
            zeroize::Zeroize::zeroize(&mut fresh);
            OWNER_PID.store(pid, Ordering::Release);
        }
    }
}

pub(crate) fn note_pid() {
    hosted::note_pid();
}

/// SymCrypt's entropy source (its `TEE_GenerateRandom` import, renamed during
/// packaging). Platform bindings are added with [`crate::provide_entropy`].
#[unsafe(no_mangle)]
extern "C" fn litebox_symcrypt_entropy(buffer: *mut u8, size: usize) {
    if size == 0 {
        return;
    }
    // Safety: SymCrypt passes a writable buffer of `size` bytes.
    entropy(unsafe { core::slice::from_raw_parts_mut(buffer, size) });
}

/// SymCrypt's fatal-error hook (its `TEE_Panic` import, renamed during packaging).
#[unsafe(no_mangle)]
extern "C" fn litebox_symcrypt_fatal(code: u32) -> ! {
    panic!("SymCrypt fatal error {code:#x}");
}

/// Stack protector canary for SymCrypt (`-mstack-protector-guard=global`).
/// Replaced with a random value by [`crate::init`] before SymCrypt first runs.
#[unsafe(no_mangle)]
static __stack_chk_guard: AtomicUsize = AtomicUsize::new(0x5d2e_a1c3_94b7_6f08);

pub(crate) fn randomize_stack_guard() {
    let mut bytes = [0u8; size_of::<usize>()];
    entropy(&mut bytes);
    __stack_chk_guard.store(usize::from_ne_bytes(bytes), Ordering::Relaxed);
}

#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
extern "C" fn __stack_chk_fail() -> ! {
    panic!("stack smashing detected in SymCrypt");
}

/// Only reached from SymCrypt's parallel-hash code (FIPS startup self-test).
/// Not cryptographic: a plain insertion sort.
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
unsafe extern "C" fn qsort(
    base: *mut u8,
    count: usize,
    size: usize,
    compare: unsafe extern "C" fn(*const c_void, *const c_void) -> i32,
) {
    for i in 1..count {
        let mut j = i;
        // Safety: `base` holds `count` elements of `size` bytes (C `qsort` contract).
        unsafe {
            while j > 0 && compare(base.add((j - 1) * size).cast(), base.add(j * size).cast()) > 0 {
                core::ptr::swap_nonoverlapping(base.add((j - 1) * size), base.add(j * size), size);
                j -= 1;
            }
        }
    }
}
