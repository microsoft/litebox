// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A LiteBox platform for the [Magnetar] zkVM.
//!
//! Magnetar proves runs of a single-hart RV64IM machine. Its guest image holds
//! all code, fixed before the run, in a text window that cannot be read as
//! data; RAM is flat, with no privilege levels, traps, interrupts or MMU. A
//! run ends at a halting `ECALL`; on a normal halt, the proof attests the
//! output frame that the run wrote.
//!
//! This platform runs one Linux guest thread in the same image as LiteBox:
//!
//! - Guest code is executed in place. The guest program is rewritten ahead of
//!   time so that each `ecall` jumps to a gate (`litebox_trampoline::riscv64`).
//!   Its code is linked at the start of the image's text ([`linker_script`]),
//!   and the embedder gives the platform a readable mirror of it ([`xip`]).
//!   The platform maps only that placed code as executable (see
//!   `litebox::platform::PageManagementProvider::preplaced_code`), and task RAM
//!   only as data.
//! - Guest memory is unisolated: the guest shares the address space, and can
//!   corrupt, the runtime.
//! - Time is a virtual clock that only the guest's progress advances
//!   ([`clock`]). With no other thread to wake it, a blocked guest thread wakes
//!   at its timeout or the next deadline of a timer that has yet to wake it,
//!   whichever is earlier; one that blocks with neither has deadlocked, and
//!   panics.
//! - Text goes to an in-image console that the host can read from the final
//!   memory, and a run ends by halting with a payload in the output frame
//!   ([`frame`]), which the proof attests; the embedder decides what each
//!   holds.
//!
//! On other targets, the crate holds only the portable parts of the platform,
//! so that they can be tested on the host, and host tools can link images
//! with its layout and linker script.
//!
//! [Magnetar]: https://github.com/microsoft/magnetar

#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

pub mod clock;
pub mod frame;
pub mod heap;
pub mod layout;
pub mod linker_script;
pub mod mm;
pub mod xip;

#[cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
mod console;
#[cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
mod gate;
#[cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
pub mod platform;
#[cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
mod rt;
#[cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
pub mod sha256;
