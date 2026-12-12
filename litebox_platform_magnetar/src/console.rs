// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The console: a buffer in guest RAM that holds the text written through
//! `MagnetarPlatform::write_console` and the runtime's diagnostics.
//!
//! The console is not part of the proven statement. It is exported as
//! `litebox_magnetar_console`, and the linker script defines
//! `LITEBOX_CONSOLE_LEN` and `LITEBOX_CONSOLE_BYTES` at its length word and
//! bytes, for an executor to print after the run.

use core::cell::UnsafeCell;

/// Bytes the console holds; later writes are dropped.
pub const CONSOLE_BYTES: usize = 64 * 1024;

#[repr(C)]
struct Console {
    len: UnsafeCell<u64>,
    bytes: UnsafeCell<[u8; CONSOLE_BYTES]>,
}

// SAFETY: Magnetar runs one hart, with no interrupts or preemption, and
// `write` does not reenter itself.
unsafe impl Sync for Console {}

#[unsafe(export_name = "litebox_magnetar_console")]
static CONSOLE: Console = Console {
    len: UnsafeCell::new(0),
    bytes: UnsafeCell::new([0; CONSOLE_BYTES]),
};

/// Appends `data` to the console, dropping what does not fit.
pub fn write(data: &[u8]) {
    // SAFETY: Only this function accesses the console, and never concurrently
    // or reentrantly (see the `Sync` impl).
    let (len, bytes) = unsafe { (&mut *CONSOLE.len.get(), &mut *CONSOLE.bytes.get()) };
    #[expect(clippy::cast_possible_truncation, reason = "at most CONSOLE_BYTES")]
    let start = *len as usize;
    let take = data.len().min(CONSOLE_BYTES - start);
    bytes[start..start + take].copy_from_slice(&data[..take]);
    *len += take as u64;
}

/// A [`core::fmt::Write`] adapter for the console.
pub struct Writer;

impl core::fmt::Write for Writer {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        write(text.as_bytes());
        Ok(())
    }
}
