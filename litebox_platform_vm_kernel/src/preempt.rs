// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Code that runs with interrupts enabled (kernel threads) takes the locks it
//! shares with the rest of the kernel with interrupts disabled, so that no
//! holder is ever preempted or interrupted. A section that holds one neither
//! blocks nor takes a lock that kernel threads hold.

use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
#[cfg(all(debug_assertions, not(test)))]
use core::sync::atomic::{AtomicU8, Ordering};
use spin::mutex::{SpinMutex, SpinMutexGuard};

/// Interrupts disabled until this drops, which enables them again only if
/// they were as the first live one began; they nest, and may drop in any order.
/// A no-op in this crate's host tests, where `cli` faults.
#[must_use = "interrupts are enabled again as it drops"]
pub struct NoPreempt {
    enabled: bool,
    counted: bool,
    _code: PhantomData<*const ()>,
}

impl NoPreempt {
    pub fn new() -> Self {
        let enabled = disable();
        Self {
            enabled,
            counted: crate::kthread::begin_section(enabled),
            _code: PhantomData,
        }
    }
}

fn disable() -> bool {
    if cfg!(test) {
        return false;
    }
    let enabled = x86_64::instructions::interrupts::are_enabled();
    x86_64::instructions::interrupts::disable();
    enabled
}

impl Default for NoPreempt {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for NoPreempt {
    fn drop(&mut self) {
        let enable = if self.counted {
            crate::kthread::end_section()
        } else {
            self.enabled
        };
        if enable {
            x86_64::instructions::interrupts::enable();
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Sections {
    live: u32,
    enable: bool,
}

impl Sections {
    pub(crate) fn begin(&mut self, enabled: bool) {
        if self.live == 0 {
            self.enable = enabled;
        }
        self.live += 1;
    }

    pub(crate) fn end(&mut self) -> bool {
        self.live -= 1;
        self.live == 0 && self.enable
    }
}

pub struct KernelMutex<T: ?Sized> {
    #[cfg(all(debug_assertions, not(test)))]
    owner: AtomicU8,
    inner: SpinMutex<T>,
}

#[cfg(all(debug_assertions, not(test)))]
const NO_OWNER: u8 = u8::MAX;

impl<T> KernelMutex<T> {
    pub const fn new(value: T) -> Self {
        Self {
            #[cfg(all(debug_assertions, not(test)))]
            owner: AtomicU8::new(NO_OWNER),
            inner: SpinMutex::new(value),
        }
    }
}

impl<T: Default> Default for KernelMutex<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized> KernelMutex<T> {
    pub fn lock(&self) -> KernelMutexGuard<'_, T> {
        let no_preempt = NoPreempt::new();
        #[cfg(all(debug_assertions, not(test)))]
        let cpu = self.check_owner();
        let guard = self.inner.lock();
        #[cfg(all(debug_assertions, not(test)))]
        self.owner.store(cpu, Ordering::Relaxed);
        KernelMutexGuard {
            guard,
            #[cfg(all(debug_assertions, not(test)))]
            owner: &self.owner,
            _no_preempt: no_preempt,
        }
    }

    pub fn lock_in<'a>(&'a self, _section: &'a NoPreempt) -> KernelMutexSectionGuard<'a, T> {
        #[cfg(all(debug_assertions, not(test)))]
        let cpu = self.check_owner();
        let guard = self.inner.lock();
        #[cfg(all(debug_assertions, not(test)))]
        self.owner.store(cpu, Ordering::Relaxed);
        KernelMutexSectionGuard {
            guard,
            #[cfg(all(debug_assertions, not(test)))]
            owner: &self.owner,
            _section: PhantomData,
        }
    }

    #[cfg(all(debug_assertions, not(test)))]
    fn check_owner(&self) -> u8 {
        let cpu = u8::try_from(crate::cpu::current().index()).expect("CPU indices fit a byte");
        assert_ne!(
            self.owner.load(Ordering::Relaxed),
            cpu,
            "a CPU takes a kernel lock it holds"
        );
        cpu
    }
}

pub struct KernelMutexGuard<'a, T: ?Sized> {
    // Dropped in this order: the lock, then interrupts.
    guard: SpinMutexGuard<'a, T>,
    #[cfg(all(debug_assertions, not(test)))]
    owner: &'a AtomicU8,
    _no_preempt: NoPreempt,
}

impl<T: ?Sized> Deref for KernelMutexGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T: ?Sized> DerefMut for KernelMutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

#[cfg(all(debug_assertions, not(test)))]
impl<T: ?Sized> Drop for KernelMutexGuard<'_, T> {
    fn drop(&mut self) {
        self.owner.store(NO_OWNER, Ordering::Relaxed);
    }
}

pub struct KernelMutexSectionGuard<'a, T: ?Sized> {
    guard: SpinMutexGuard<'a, T>,
    #[cfg(all(debug_assertions, not(test)))]
    owner: &'a AtomicU8,
    _section: PhantomData<&'a NoPreempt>,
}

impl<T: ?Sized> Deref for KernelMutexSectionGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T: ?Sized> DerefMut for KernelMutexSectionGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

#[cfg(all(debug_assertions, not(test)))]
impl<T: ?Sized> Drop for KernelMutexSectionGuard<'_, T> {
    fn drop(&mut self) {
        self.owner.store(NO_OWNER, Ordering::Relaxed);
    }
}
