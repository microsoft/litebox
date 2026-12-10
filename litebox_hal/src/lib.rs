// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Hardware abstraction layer for LiteBox kernel-mode runners: what a VM
//! cannot do by itself and gets from its (virtual) hardware, firmware, or
//! hypervisor. Each module states the hardware it assumes. [`devices`] puts
//! devices behind device-neutral types; runners choose and wire the sources.

#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

#[cfg(target_arch = "x86_64")]
pub mod acpi;
#[cfg(target_arch = "x86_64")]
pub mod clock;
#[cfg(target_arch = "x86_64")]
pub mod devices;
pub mod dma;
#[cfg(target_arch = "x86_64")]
pub mod hyperv;
#[cfg(target_arch = "x86_64")]
pub mod interrupt;
#[cfg(target_arch = "x86_64")]
pub mod kvmclock;
#[cfg(target_arch = "x86_64")]
pub mod pci;
#[cfg(target_arch = "x86_64")]
pub mod power;
pub mod prk;
#[cfg(target_arch = "x86_64")]
pub mod rng;
#[cfg(target_arch = "x86_64")]
pub mod serial;
#[cfg(target_arch = "x86_64")]
pub mod steal_time;
#[cfg(target_arch = "x86_64")]
pub mod virtio;
