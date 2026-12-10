// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Runs one Linux program in ring 3 on the LiteBox VM kernel.
//!
//! - The kernel runs one program per process, and ends the process once the
//!   program's exit status is in.
//! - Code syscall-rewritten ahead of time calls into the shim; the kernel
//!   reflects every other `syscall` to it, a kernel round trip. For the fast
//!   path, rewrite libc ahead of time, and static programs that make many
//!   syscalls.
//! - Process entry, heap, and panics: `litebox_platform_vm_userland::start`.

#![cfg(target_arch = "x86_64")]
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

mod linux;

litebox_platform_vm_userland::entry!(linux::serve);
