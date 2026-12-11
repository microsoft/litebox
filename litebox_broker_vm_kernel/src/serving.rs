// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::readiness::KernelReadiness;
use alloc::sync::Arc;
#[cfg(not(test))]
use litebox_platform_vm_kernel::kthread::{local as word, set_local as set_word};

/// Bit 0 of the word: publishing the console's `WRITE` to its waiters alone.
/// The rest: the address of the served association's readiness `Arc`, or zero.
const PUBLISHING: usize = 1;

/// Runs `f`, which serves the requests of the association with readiness
/// `association`. In a call, outside a kernel thread (see `calls`), the
/// association is not recorded ([`served`] is `None`): it has no
/// notifications to wait for.
pub(crate) fn serve<T>(association: &Arc<KernelReadiness>, f: impl FnOnce() -> T) -> T {
    if !threaded() {
        return f();
    }
    let outer = word();
    let address = core::ptr::from_ref(association).expose_provenance();
    debug_assert_eq!(address & PUBLISHING, 0, "an `Arc` is aligned");
    // Safety: `association`'s address, which outlives `f`, after which the
    // word is restored.
    unsafe { set_word(address) };
    let result = f();
    // Safety: the word's value before.
    unsafe { set_word(outer) };
    result
}

pub(crate) fn served() -> Option<Arc<KernelReadiness>> {
    let address = word() & !PUBLISHING;
    if address == 0 {
        return None;
    }
    // Safety: only this module sets the word (`set_local`'s contract), so a
    // nonzero address is the `association` of the `serve` that the thread
    // runs (only the thread reads its word), which outlives it.
    let association =
        unsafe { &*core::ptr::with_exposed_provenance::<Arc<KernelReadiness>>(address) };
    Some(association.clone())
}

/// Runs `f`, which publishes the console's `WRITE` to its waiters alone (see
/// [`publishing_console`]); outside a kernel thread, to everyone.
pub(crate) fn publish_console<T>(f: impl FnOnce() -> T) -> T {
    if !threaded() {
        return f();
    }
    let outer = word();
    // Safety: the word's value with the publishing bit, which `served` masks.
    unsafe { set_word(outer | PUBLISHING) };
    let result = f();
    // Safety: the word's value before.
    unsafe { set_word(outer) };
    result
}

/// Whether the running broker work publishes the console's `WRITE` to its
/// waiters alone.
pub(crate) fn publishing_console() -> bool {
    word() & PUBLISHING != 0
}

#[cfg(not(test))]
fn threaded() -> bool {
    litebox_platform_vm_kernel::kthread::in_kthread()
}

#[cfg(test)]
fn threaded() -> bool {
    true
}

#[cfg(test)]
fn word() -> usize {
    0
}

#[cfg(test)]
unsafe fn set_word(_word: usize) {}
