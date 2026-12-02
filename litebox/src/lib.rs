// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! # LiteBox
//!
//! > A security-focused library OS.
//!
//! LiteBox exposes a [`nix`](https://docs.rs/nix)/[`rustix`](https://docs.rs/rustix)-like interface
//! "above" when it is provided a `Platform` interface "below".
//!
//! To use LiteBox, you must provide a type that implements the [`platform::Provider`] trait; then,
//! one obtains a Rust-friendly POSIX-like interface (i.e., "nix-like" interface) via the rest of
//! the modules in this crate.

#![no_std]

extern crate alloc;

pub mod address_space;
pub mod arch;
pub mod event;
pub mod fd;
pub mod fs;
pub mod guest_fd;
pub mod inet_socket;
pub mod mm;
pub mod pipes;
pub mod platform;
pub mod process;
pub mod random;
pub mod segment;
pub mod shim;
pub mod sync;
pub mod thread;
pub mod tls;
pub mod unix_socket;
pub mod user_pointers;
pub mod vsock_socket;

// The core [`LiteBox`] object itself, re-exported here publicly, just to keep management of the
// code cleaner.
mod litebox;
pub use litebox::LiteBox;

// Explicitly-private, the utilities are not exposed to users of LiteBox, and are intended entirely
// to contain implementation-internal code.
mod utilities;

// Public utilities that might be used in other LiteBox crates.
pub mod utils;

mod broker;
